// Package migrate upgrades the cryptography of objects in a store to a
// target policy.
//
//   - RWP objects that do not meet the policy are re-wrapped: only the
//     header changes, the encrypted payload is copied byte for byte.
//   - OpenPGP messages are decrypted with the supplied keys and re-encrypted
//     as RWP next to the original ("<key>.rwp").
//
// Every rewritten object is verified by fully decrypting it with the new
// header before it replaces anything, so a failure never loses data.
// Progress is appended to an optional journal so interrupted runs resume.
package migrate

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	pgperrors "github.com/ProtonMail/go-crypto/openpgp/errors"

	"filippo.io/age"

	"github.com/miteshpant/rewrap"
	"github.com/miteshpant/rewrap/pkg/agex"
	"github.com/miteshpant/rewrap/pkg/cmsx"
	"github.com/miteshpant/rewrap/pkg/keyring"
	"github.com/miteshpant/rewrap/pkg/pgp"
	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/rwp"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/store"
	"github.com/miteshpant/rewrap/pkg/zipx"
)

// Item statuses.
const (
	StatusPlanned = "planned"
	StatusDone    = "done"
	StatusSkipped = "skipped"
	StatusFailed  = "failed"
)

// Actions.
const (
	ActionRewrap     = "rewrap" // header-only: new key wrapping, same data key and payload
	ActionRekey      = "rekey"  // full re-encryption with a fresh data key
	ActionImportPGP  = "import-pgp"
	ActionUpgradePGP = "upgrade-openpgp"
	ActionUpgradeAge = "upgrade-age"
	ActionUpgradeCMS = "upgrade-cms"
	ActionUpgradeZip = "upgrade-zip"
	ActionNone       = "none"
)

// ImportSuffix is appended to the key of objects re-encrypted from another
// format.
const ImportSuffix = ".rwp"

// Options configures a migration.
type Options struct {
	Target          string             // policy to migrate to ("" = default policy)
	DryRun          bool               // plan only, change nothing
	Workers         int                // concurrent objects (default 4)
	Journal         string             // JSONL file recording progress, for resume
	PGPKeys         openpgp.EntityList // private keys: the old ones to decrypt, and the new ones to verify upgrades
	PGPRecipients   openpgp.EntityList // post-quantum public keys to upgrade OpenPGP messages to (openpgp policies)
	KeepOriginal    bool               // openpgp, age, cms and zip policies: write the upgraded copy next to the original (name.pq.gpg)
	AgeIdentities   []age.Identity     // age policies: current identities to decrypt, and the new one to verify
	AgeRecipients   []age.Recipient    // age policies: post-quantum (age1pq1) recipients to upgrade to
	CMSKeys         []any              // cms policies: current private keys to decrypt, and the new ML-KEM key to verify
	CMSRecipients   []cmsx.Recipient   // cms policies: ML-KEM recipients to upgrade to
	ZipPassword     []byte             // zip policies: the archives' current password
	ZipNewPassword  []byte             // zip policies: a new password (default: keep the current one)
	ReplaceOriginal bool               // delete imported originals after a verified write
	// AllowFewerRecipients lets an OpenPGP, age or CMS upgrade encrypt to
	// fewer recipients than the original had. Without it, such a file is
	// left as it is: an escrow or colleague's key would otherwise be dropped
	// silently.
	AllowFewerRecipients bool
	// CMSAuthAttrs writes the RFC 5083 authenticated content-type
	// attribute for content other than id-data (see cmsx.Options). Off by
	// default: OpenSSL cannot read such messages.
	CMSAuthAttrs bool
	// HeaderOnly upgrades RWP files by rewriting only the header: fast, but
	// the data key and payload stay the same, so anyone holding an older copy
	// of the file (backups, previous object versions, an attacker's
	// recording) can still decrypt it once the old key is broken. The
	// default re-encrypts with a fresh data key.
	HeaderOnly bool
	Progress   func(Item)
}

// Item is the outcome for one object.
type Item struct {
	Key      string `json:"key"`
	Location string `json:"location,omitempty"`
	Format   string `json:"format,omitempty"`
	Action   string `json:"action,omitempty"`
	Status   string `json:"status"`
	Reason   string `json:"reason,omitempty"`
	Output   string `json:"output,omitempty"`
	Time     string `json:"time,omitempty"`

	// ContentVersion is the version of the content migration wrote; the
	// journal skips the object on a rerun only while it is unchanged and
	// the target policy (Target) is the same.
	ContentVersion string `json:"content_version,omitempty"`
	Target         string `json:"target,omitempty"`
	// TargetDef fingerprints what Target meant when the entry was written:
	// the policy's definition and the keys retired by then. A journal entry
	// counts only while it is the same (QA MIG-10).
	TargetDef string `json:"target_def,omitempty"`

	version    string // content version read before migrating (in-place replacement only if unchanged)
	versionErr error
}

// Report summarizes a migration.
type Report struct {
	Target   string         `json:"target"`
	Warnings []string       `json:"warnings,omitempty"`
	DryRun   bool           `json:"dry_run"`
	Started  time.Time      `json:"started"`
	Finished time.Time      `json:"finished"`
	Counts   map[string]int `json:"counts"`
	Items    []Item         `json:"items"`
}

type runner struct {
	format    string // target policy format
	st        store.Store
	c         *rewrap.Client
	o         Options
	done      map[string]string // journal: key -> content version written by migration
	mu        sync.Mutex
	journal   *os.File
	targetDef string // see Item.TargetDef
	targetPQ  bool   // the target policy is post-quantum
	rep       *Report

	// zipSamePassword is set when an archive upgraded from ZipCrypto keeps
	// its password (guarded by mu).
	zipSamePassword bool
}

// Run migrates every object in st that is below the target policy.
// targetFingerprint hashes the target policy's definition and the KIDs
// of the keyring's retired keys.
func (r *runner) targetFingerprint() string {
	p, _ := r.c.Policies.Get(r.o.Target)
	h := sha256.New()
	json.NewEncoder(h).Encode(p)
	if r.c.Keys != nil {
		var retired []string
		for _, k := range r.c.Keys.Keys() {
			if k.Status == keyring.StatusRetired {
				retired = append(retired, k.KID)
			}
		}
		sort.Strings(retired)
		json.NewEncoder(h).Encode(retired)
	}
	return hex.EncodeToString(h.Sum(nil)[:12])
}

// retiredKIDs lists the recipients of h wrapped to a key the keyring holds
// as retired.
func (r *runner) retiredKIDs(h *rwp.Header) []string {
	if r.c.Keys == nil {
		return nil
	}
	var out []string
	for _, rc := range h.Recipients {
		if k, ok := r.c.Keys.Get(rc.KID); ok && k.Status == keyring.StatusRetired {
			out = append(out, rc.KID)
		}
	}
	return out
}

// otherRecipients lists the recipients of h that this migration cannot
// keep: keys whose private part the keyring does not hold (a colleague's or
// an escrow key) and KMS recipients of a type with no provider configured.
func (r *runner) otherRecipients(h *rwp.Header) []string {
	var out []string
	for _, rc := range h.Recipients {
		if strings.HasPrefix(rc.Type, "kms:") {
			if r.c.HasProvider(rc.Type) {
				continue
			}
		} else if r.c.Keys != nil {
			if k, ok := r.c.Keys.Get(rc.KID); ok && len(k.Private) > 0 {
				continue
			}
		}
		name := rc.KID
		if name == "" {
			name = rc.Type
		}
		out = append(out, name)
	}
	return out
}

// inPlaceUpgrade lists the actions that replace a file with a post-quantum
// copy of the same format, which older readers cannot open.
var inPlaceUpgrade = map[string]bool{ActionUpgradePGP: true, ActionUpgradeAge: true, ActionUpgradeCMS: true}

// KeptOriginalsWarning is the report warning when OpenPGP files were
// imported to RWP next to their originals.
const KeptOriginalsWarning = "%d OpenPGP original(s) kept next to the new .rwp copies, for rollback: they are still quantum-vulnerable and the next scan still counts them. Once every reader can open the .rwp copies, delete the originals or migrate again with --replace-original"

// InPlaceWarning is the report warning when OpenPGP, age or CMS files are
// replaced by post-quantum copies (REM-5).
const InPlaceWarning = "%d %s file(s) replaced in place by post-quantum copies: only software with post-quantum support for this format can open them (older versions cannot; Rewrap opens these files only to migrate them and has no command to decrypt them for you). Check that every reader can open one before migrating the rest, or pass --keep-original to write the copies next to the originals"

// NotPostQuantumWarning is the report warning for a target policy that is
// not post-quantum.
const NotPostQuantumWarning = "the target policy %q is not post-quantum: a quantum computer could decrypt files migrated to it. Files that are already post-quantum are left as they are"

func Run(ctx context.Context, st store.Store, c *rewrap.Client, o Options) (*Report, error) {
	if o.Target == "" {
		o.Target = c.Policies.Default
	}
	target, ok := c.Policies.Get(o.Target)
	if !ok {
		return nil, fmt.Errorf("migrate: unknown policy %q", o.Target)
	}
	if target.EffectiveFormat() == policy.FormatOpenPGP {
		if len(o.PGPRecipients) == 0 {
			return nil, fmt.Errorf("migrate: policy %q upgrades OpenPGP messages: pass the post-quantum public key with --pgp-recipient", o.Target)
		}
		seen := map[string]bool{}
		for _, e := range o.PGPRecipients {
			if !pgp.IsPostQuantumKey(e) {
				return nil, fmt.Errorf("migrate: --pgp-recipient key %X is not post-quantum (create one with `rewrap pgp keygen`)", e.PrimaryKey.Fingerprint)
			}
			if err := once(seen, fmt.Sprintf("%X", e.PrimaryKey.Fingerprint), "--pgp-recipient"); err != nil {
				return nil, err
			}
		}
	} else if target.EffectiveFormat() == policy.FormatAge {
		if len(o.AgeRecipients) == 0 {
			return nil, fmt.Errorf("migrate: policy %q upgrades age files: pass the post-quantum recipient with --age-recipient", o.Target)
		}
		seen := map[string]bool{}
		for _, rc := range o.AgeRecipients {
			hr, ok := rc.(*age.HybridRecipient)
			if !ok {
				return nil, fmt.Errorf("migrate: --age-recipient must be post-quantum (age1pq1…)")
			}
			if err := once(seen, hr.String(), "--age-recipient"); err != nil {
				return nil, err
			}
		}
	} else if target.EffectiveFormat() == policy.FormatCMS {
		if len(o.CMSRecipients) == 0 {
			return nil, fmt.Errorf("migrate: policy %q upgrades CMS messages: pass the ML-KEM public key or certificate (--cms-recipient; cms_recipients on an agent)", o.Target)
		}
		seen := map[string]bool{}
		for _, rc := range o.CMSRecipients {
			if rc.Name() != target.KEM {
				hint := ""
				if rc.Name() == "ML-KEM-1024" {
					hint = `; for ML-KEM-1024 recipients, define a CMS policy with "kem": "ML-KEM-1024" in a --policies file (see docs/migrating.md)`
				}
				return nil, fmt.Errorf("migrate: policy %q needs %s recipients, --cms-recipient is %s%s", o.Target, target.KEM, rc.Name(), hint)
			}
			if err := once(seen, rc.ID(), "--cms-recipient"); err != nil {
				return nil, err
			}
		}
	} else if target.EffectiveFormat() == policy.FormatZip {
		if len(o.ZipPassword) == 0 {
			return nil, fmt.Errorf("migrate: policy %q re-encrypts ZIP archives: pass the current password (--zip-password-file; zip_password_file on an agent)", o.Target)
		}
	} else if !o.DryRun {
		// Fail fast if the target policy cannot be encrypted to.
		if _, _, err := c.Wrappers(o.Target); err != nil {
			return nil, err
		}
	}
	if o.Workers <= 0 {
		o.Workers = 4
	}
	r := &runner{format: target.EffectiveFormat(), st: st, c: c, o: o, done: map[string]string{}, targetPQ: target.PostQuantum(),
		rep: &Report{Target: o.Target, DryRun: o.DryRun, Started: time.Now().UTC(), Counts: map[string]int{}}}
	if !r.targetPQ {
		r.rep.Warnings = append(r.rep.Warnings, fmt.Sprintf(NotPostQuantumWarning, o.Target))
	}
	if o.Journal != "" {
		if err := r.openJournal(); err != nil {
			return nil, err
		}
		defer r.journal.Close()
	}

	keys := make(chan store.Object)
	var wg sync.WaitGroup
	for i := 0; i < o.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for obj := range keys {
				if it, ok := r.process(ctx, obj); ok {
					r.record(it)
				}
			}
		}()
	}
	if v, ok := st.(interface {
		VersioningEnabled(context.Context) (bool, error)
	}); ok {
		if on, err := v.VersioningEnabled(ctx); err == nil && on {
			r.rep.Warnings = append(r.rep.Warnings, "bucket versioning is on: previous versions of every migrated object keep the old, quantum-vulnerable copies; delete or expire noncurrent versions of data that must stay secret")
		}
	}
	err := st.Walk(ctx, func(obj store.Object) error {
		select {
		case keys <- obj:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	close(keys)
	wg.Wait()
	if r.zipSamePassword {
		r.rep.Warnings = append(r.rep.Warnings, ZipSamePasswordWarning)
	}
	if !o.ReplaceOriginal {
		// TR-2: an imported OpenPGP file keeps its original next to the new
		// .rwp copy (for rollback); the original stays quantum-vulnerable
		// and the next scan still counts it, so say so.
		n := 0
		for _, it := range r.rep.Items {
			if (it.Status == StatusDone || it.Status == StatusPlanned) && it.Action == ActionImportPGP {
				n++
			}
		}
		if n > 0 {
			r.rep.Warnings = append(r.rep.Warnings, fmt.Sprintf(KeptOriginalsWarning, n))
		}
	}
	if !o.KeepOriginal {
		n := 0
		for _, it := range r.rep.Items {
			if (it.Status == StatusDone || it.Status == StatusPlanned) && inPlaceUpgrade[it.Action] {
				n++
			}
		}
		if n > 0 {
			r.rep.Warnings = append(r.rep.Warnings, fmt.Sprintf(InPlaceWarning, n, formatName(r.format)))
		}
	}
	rank := map[string]int{StatusFailed: 0, StatusDone: 1, StatusPlanned: 2, StatusSkipped: 3}
	sort.SliceStable(r.rep.Items, func(i, j int) bool {
		a, b := r.rep.Items[i], r.rep.Items[j]
		if rank[a.Status] != rank[b.Status] {
			return rank[a.Status] < rank[b.Status]
		}
		return a.Key < b.Key
	})
	r.rep.Finished = time.Now().UTC()
	return r.rep, err
}

func (r *runner) openJournal() error {
	r.targetDef = r.targetFingerprint()
	if b, err := os.ReadFile(r.o.Journal); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			var it Item
			// An entry counts only for the same target policy, defined the
			// same way and with the same keys retired: otherwise a rerun
			// checks every file again (reading a header is cheap).
			if json.Unmarshal(sc.Bytes(), &it) == nil && it.Status == StatusDone && it.ContentVersion != "" && it.Target == r.o.Target && it.TargetDef == r.targetDef {
				r.done[it.Key] = it.ContentVersion
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if r.o.DryRun {
		r.journal, _ = os.Open(os.DevNull)
		return nil
	}
	f, err := os.OpenFile(r.o.Journal, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	r.journal = f
	return nil
}

func (r *runner) record(it Item) {
	it.Time = time.Now().UTC().Format(time.RFC3339)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rep.Items = append(r.rep.Items, it)
	r.rep.Counts[it.Status]++
	if r.journal != nil && !r.o.DryRun && it.Status == StatusDone {
		it.Target, it.TargetDef = r.o.Target, r.targetDef
		b, _ := json.Marshal(it)
		r.journal.Write(append(b, '\n'))
	}
	if r.o.Progress != nil {
		r.o.Progress(it)
	}
}

// process decides what to do with one object. ok=false means the object
// holds no cryptography and is not reported.
func (r *runner) process(ctx context.Context, obj store.Object) (Item, bool) {
	it := Item{Key: obj.Key, Location: r.st.URL(obj.Key)}
	if obj.Skip != "" {
		// Reported, so nothing in the tree is passed over silently (QA
		// MIG-16).
		it.Status, it.Action, it.Reason = StatusSkipped, ActionNone, obj.Skip
		return it, true
	}
	if obj.Leftover {
		// Never migrated in place: it may be another run's file in flight
		// (QA MIG-11).
		it.Status, it.Action, it.Reason = StatusSkipped, ActionNone, store.LeftoverReason
		return it, true
	}
	if vs, ok := r.st.(store.Versioned); ok && obj.Err == nil {
		// Read the version first: anything written after this point must
		// not be overwritten with content migrated from the older version.
		it.version, it.versionErr = vs.Version(ctx, obj.Key)
	}
	if obj.Err != nil {
		it.Status, it.Reason = StatusFailed, "cannot read: "+obj.Err.Error()
		return it, true
	}
	if v := r.done[obj.Key]; v != "" && v == it.version {
		// Migrated earlier and unchanged since: skip without reading it.
		it.Status, it.Reason, it.Action = StatusSkipped, "already migrated (journal)", ActionNone
		return it, true
	}
	head, _, err := r.st.ReadHead(ctx, obj.Key, scan.HeadSize)
	if err != nil {
		it.Status, it.Reason = StatusFailed, err.Error()
		return it, true
	}
	if r.format == policy.FormatZip && bytes.HasPrefix(head, []byte("PK\x03\x04")) {
		// The detector sees only the first entry; any entry may be encrypted.
		it.Format = scan.FormatZip
		return r.planZipUpgrade(ctx, it), true
	}
	f := scan.Detect(obj.Key, head, scan.Options{})
	if f == nil {
		return it, false
	}
	it.Format = f.Format

	switch f.Format {
	case scan.FormatRWP:
		if r.format != policy.FormatRWP {
			it.Status, it.Action = StatusSkipped, ActionNone
			it.Reason = fmt.Sprintf("RWP file; the target policy uses %s format (files are not converted between formats)", formatName(r.format))
			return it, true
		}
		h, err := rwp.ReadHeader(bytes.NewReader(head))
		if err != nil {
			it.Status, it.Reason = StatusFailed, err.Error()
			return it, true
		}
		retired := r.retiredKIDs(h)
		if ok, _ := r.c.Policies.Compliant(h, r.o.Target); ok && len(retired) == 0 {
			it.Status, it.Reason, it.Action = StatusSkipped, "already compliant", ActionNone
			return it, true
		}
		if !r.targetPQ && policy.HeaderPostQuantum(h) && len(retired) == 0 {
			// Never a silent downgrade: a quantum computer could open the
			// result (REM-3).
			it.Status, it.Action = StatusSkipped, ActionNone
			it.Reason = fmt.Sprintf("already post-quantum; the target policy %q is not, so migrating would weaken it: left as it is", r.o.Target)
			return it, true
		}
		if others := r.otherRecipients(h); len(others) > 0 && !r.o.AllowFewerRecipients {
			// The upgrade encrypts to this keyring's active key only: the
			// other recipients would lose access silently (REM-2).
			it.Action = ActionRekey
			if r.o.HeaderOnly {
				it.Action = ActionRewrap
			}
			return fail(it, fmt.Errorf("also encrypted to %d key(s) this keyring cannot open (%s): the upgrade would encrypt it only to this keyring's key, and their holders would lose access. Have them upgrade it, or pass --allow-fewer-recipients to drop them; left as it is",
				len(others), strings.Join(others, ", "))), true
		}
		it.Action = ActionRekey
		if len(retired) > 0 {
			// A key is retired when it should no longer protect data, often
			// because it may be exposed: files still wrapped to it are not
			// compliant, whatever their policy says (QA MIG-9).
			it.Reason = "wrapped to retired key " + strings.Join(retired, ", ")
		}
		if r.o.HeaderOnly {
			it.Action = ActionRewrap
			it.Reason = headerOnlyNote
		}
		if r.o.DryRun {
			it.Status = StatusPlanned
			return it, true
		}
		if r.o.HeaderOnly {
			return r.written(ctx, r.rewrap(ctx, it)), true
		}
		return r.written(ctx, r.rekey(ctx, it)), true

	case scan.FormatOpenPGP:
		if r.format == policy.FormatOpenPGP {
			return r.planPGPUpgrade(ctx, it, head), true
		}
		if r.format != policy.FormatRWP {
			it.Status, it.Action = StatusSkipped, ActionNone
			it.Reason = fmt.Sprintf("OpenPGP message; the target policy uses %s format (files are not converted between formats)", formatName(r.format))
			return it, true
		}
		it.Action = ActionImportPGP
		if len(r.o.PGPKeys) == 0 {
			it.Status, it.Reason = StatusSkipped, "OpenPGP message: pass the private key (--pgp-key) to import it"
			return it, true
		}
		if _, _, err := r.st.ReadHead(ctx, obj.Key+ImportSuffix, 1); err == nil {
			it.Status, it.Reason, it.Action = StatusSkipped, "already imported", ActionNone
			return it, true
		}
		if r.o.DryRun {
			// The keys must open the message, as for an upgrade (REM-9):
			// only the session key is decrypted.
			src, err := r.st.Open(ctx, obj.Key)
			if err != nil {
				return fail(it, err), true
			}
			_, err = r.openPGP(src)
			src.Close()
			if err != nil {
				return fail(it, err), true
			}
			it.Status, it.Output = StatusPlanned, r.st.URL(obj.Key+ImportSuffix)
			return it, true
		}
		return r.importPGP(ctx, it), true
	}

	if f.Format == scan.FormatAge && r.format == policy.FormatAge {
		return r.planAgeUpgrade(ctx, it, head), true
	}
	if f.Format == scan.FormatCMS && r.format == policy.FormatCMS {
		return r.planCMSUpgrade(ctx, it), true
	}
	it.Status, it.Action = StatusSkipped, ActionNone
	it.Reason = "not automated: " + f.Advice
	if f.Advice == "" {
		it.Reason = fmt.Sprintf("%s is not migrated automatically", f.Format)
	}
	return it, true
}

// tempFile stages a candidate: next to the target when the store says
// where (a rename then replaces it), otherwise in $TMPDIR.
func (r *runner) tempFile(key string) (*os.File, error) {
	if s, ok := r.st.(store.Stager); ok {
		if dir := s.TempDir(key); dir != "" {
			if f, err := store.CreateTemp(dir, ".rewrap-*"); err == nil {
				return f, nil
			}
		}
	}
	return os.CreateTemp("", "rewrap-migrate-*")
}

func cleanup(f *os.File) {
	f.Close()
	store.Discard(f.Name())
}

const headerOnlyNote = "header-only: the data key is unchanged, so older copies of this file stay exposed once the old key is broken"

// rekey re-encrypts an RWP object with a fresh data key and verifies the
// result decrypts to the same plaintext.
func (r *runner) rekey(ctx context.Context, it Item) Item {
	src, err := r.st.Open(ctx, it.Key)
	if err != nil {
		return fail(it, err)
	}
	tmp, err := r.tempFile(it.Key)
	if err != nil {
		src.Close()
		return fail(it, err)
	}
	defer cleanup(tmp)
	sum, err := r.c.RekeyStream(tmp, src, r.o.Target)
	src.Close()
	if err != nil {
		return fail(it, err)
	}
	if err := r.verify(tmp, sum); err != nil {
		return fail(it, fmt.Errorf("verification failed, original left untouched: %w", err))
	}
	if err := r.replace(ctx, it, it.Key, tmp); err != nil {
		return fail(it, err)
	}
	it.Status, it.Output = StatusDone, it.Location
	return it
}

// rewrap replaces the header of an RWP object and verifies the result.
func (r *runner) rewrap(ctx context.Context, it Item) Item {
	src, err := r.st.Open(ctx, it.Key)
	if err != nil {
		return fail(it, err)
	}
	tmp, err := r.tempFile(it.Key)
	if err != nil {
		src.Close()
		return fail(it, err)
	}
	defer cleanup(tmp)
	err = r.c.RewrapStream(tmp, src, r.o.Target)
	src.Close()
	if err != nil {
		return fail(it, err)
	}
	if err := r.verify(tmp, nil); err != nil {
		return fail(it, fmt.Errorf("verification failed, original left untouched: %w", err))
	}
	if err := r.replace(ctx, it, it.Key, tmp); err != nil {
		return fail(it, err)
	}
	it.Status, it.Output = StatusDone, it.Location
	return it
}

// importPGP decrypts an OpenPGP message and re-encrypts it as RWP.
func (r *runner) importPGP(ctx context.Context, it Item) Item {
	src, err := r.st.Open(ctx, it.Key)
	if err != nil {
		return fail(it, err)
	}
	defer src.Close()
	msg, err := r.openPGP(src)
	if err != nil {
		return fail(it, err)
	}
	md := msg.Details
	tmp, err := r.tempFile(it.Key)
	if err != nil {
		return fail(it, err)
	}
	defer cleanup(tmp)
	h := sha256.New()
	meta := map[string]string{"imported_from": scan.FormatOpenPGP, "original": it.Key}
	if err := r.c.EncryptStream(tmp, io.TeeReader(md.UnverifiedBody, h), r.o.Target, meta); err != nil {
		return fail(it, fmt.Errorf("pgp: %w", err)) // includes integrity (MDC) failures
	}
	if md.SignatureError != nil {
		return fail(it, fmt.Errorf("pgp signature: %w", md.SignatureError))
	}
	if err := msg.Finish(); err != nil {
		return fail(it, err)
	}
	if err := r.verify(tmp, h.Sum(nil)); err != nil {
		return fail(it, fmt.Errorf("verification failed: %w", err))
	}
	out := it.Key + ImportSuffix
	if err := r.put(ctx, out, it.Key, tmp); err != nil {
		return fail(it, err)
	}
	if r.o.ReplaceOriginal {
		// Only the version that was imported is deleted: a newer one stays.
		var err error
		if ex, ok := r.st.(store.Exclusive); ok && it.versionErr == nil && it.version != "" {
			err = ex.DeleteIf(ctx, it.Key, it.version)
		} else {
			err = r.st.Delete(ctx, it.Key)
		}
		if errors.Is(err, store.ErrChanged) {
			it.Reason = "imported; the original changed meanwhile, so it was kept: import it again"
		} else if err != nil {
			it.Reason = "imported, but deleting the original failed: " + err.Error()
		}
	}
	if !r.o.ReplaceOriginal && it.Reason == "" {
		it.Reason = "original kept"
	}
	it.Status, it.Output = StatusDone, r.st.URL(out)
	return it
}

// verify decrypts the candidate file completely with the client's keys and,
// when wantHash is set, compares the plaintext hash.
func (r *runner) verify(f *os.File, wantHash []byte) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	h := sha256.New()
	hdr, err := r.c.DecryptStream(h, f)
	if err != nil {
		return err
	}
	if ok, reason := r.c.Policies.Compliant(hdr, r.o.Target); !ok {
		return errors.New(reason)
	}
	if wantHash != nil && !bytes.Equal(h.Sum(nil), wantHash) {
		return errors.New("plaintext hash mismatch")
	}
	return nil
}

// replace writes the candidate to dest. When dest is the item's own key
// (in-place upgrade) on a versioned store, it is replaced only if unchanged
// since migration started, keeping its attributes.
func (r *runner) replace(ctx context.Context, it Item, dest string, f *os.File) error {
	vs, ok := r.st.(store.Versioned)
	if !ok || dest != it.Key {
		return r.put(ctx, dest, it.Key, f)
	}
	if it.versionErr != nil {
		return it.versionErr
	}
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return vs.PutIf(ctx, dest, f, st.Size(), it.version)
}

// written records the version of what migration wrote, for the journal.
func (r *runner) written(ctx context.Context, it Item) Item {
	if vs, ok := r.st.(store.Versioned); ok && it.Status == StatusDone {
		it.ContentVersion, _ = vs.Version(ctx, it.Key)
	}
	return it
}

// put writes a new object next to the original, from (an imported or
// upgraded copy), with the original's access. It never overwrites one that
// appeared meanwhile.
func (r *runner) put(ctx context.Context, key, from string, f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if ex, ok := r.st.(store.Exclusive); ok {
		var err error
		if d, ok := r.st.(store.Derived); ok {
			err = d.PutNewFrom(ctx, key, f, st.Size(), from)
		} else {
			err = ex.PutNew(ctx, key, f, st.Size())
		}
		if errors.Is(err, store.ErrExists) {
			return fmt.Errorf("%s already exists: not overwritten", r.st.URL(key))
		}
		return err
	}
	return r.st.Put(ctx, key, f, st.Size())
}

func fail(it Item, err error) Item {
	it.Status, it.Reason = StatusFailed, err.Error()
	return it
}

// planPGPUpgrade decides what to do with an OpenPGP message under an
// OpenPGP target policy.
func (r *runner) planPGPUpgrade(ctx context.Context, it Item, head []byte) Item {
	if pgp.MessageIsPostQuantum(head) {
		it.Status, it.Action, it.Reason = StatusSkipped, ActionNone, "already post-quantum OpenPGP"
		return it
	}
	if r.o.KeepOriginal {
		if _, _, err := r.st.ReadHead(ctx, pqName(it.Key), 1); err == nil {
			it.Status, it.Action, it.Reason = StatusSkipped, ActionNone, "post-quantum copy already exists"
			return it
		}
	}
	it.Action = ActionUpgradePGP
	if len(r.o.PGPKeys) == 0 {
		it.Status, it.Reason = StatusSkipped, "pass the current private key (--pgp-key) to upgrade it"
		return it
	}
	if r.o.DryRun {
		// The same checks as the upgrade, short of re-encrypting: the keys
		// must open the message and every recipient must be kept (QA
		// MIG-14). Only the session key is decrypted.
		src, err := r.st.Open(ctx, it.Key)
		if err != nil {
			return fail(it, err)
		}
		defer src.Close()
		msg, err := r.openPGP(src)
		if err != nil {
			return fail(it, err)
		}
		added, err := r.pgpRecipients(msg.Details)
		if err != nil {
			return fail(it, err)
		}
		it.Status, it.Output, it.Reason = StatusPlanned, r.st.URL(r.upgradeDest(it.Key)), added
		return it
	}
	return r.written(ctx, r.upgradePGP(ctx, it))
}

// openPGP starts reading an OpenPGP message with the keys given.
func (r *runner) openPGP(src io.Reader) (*pgp.Message, error) {
	msg, err := pgp.OpenMessage(src, r.o.PGPKeys)
	var ue pgperrors.UnsupportedError
	if errors.Is(err, pgp.ErrNotOneMessage) {
		return nil, err
	} else if errors.As(err, &ue) && strings.Contains(string(ue), "not integrity protected") {
		return nil, errors.New("pgp: the message has no integrity protection (no MDC: written by very old software, or with --rfc2440), so Rewrap cannot check that it decrypts to the original content and does not upgrade it; left as it is")
	} else if err != nil {
		return nil, fmt.Errorf("pgp: cannot decrypt with the keys given: %w", err)
	}
	return msg, nil
}

// pgpRecipients refuses an upgrade to fewer recipients than the message
// has, and otherwise returns the note for one to more.
func (r *runner) pgpRecipients(md *openpgp.MessageDetails) (string, error) {
	had := len(md.EncryptedToKeyIds)
	if md.IsSymmetricallyEncrypted {
		had++
	}
	if msg := r.fewerRecipients(had, len(r.o.PGPRecipients), "--pgp-recipient"); msg != "" {
		return "", errors.New(msg)
	}
	return moreRecipients(had, len(r.o.PGPRecipients)), nil
}

// upgradePGP re-encrypts an OpenPGP message to post-quantum keys and replaces
// it in place, after decrypting the result with the new key and comparing
// the content hash. Armor and the inner file name are kept.
func (r *runner) upgradePGP(ctx context.Context, it Item) Item {
	src, err := r.st.Open(ctx, it.Key)
	if err != nil {
		return fail(it, err)
	}
	defer src.Close()
	msg, err := r.openPGP(src)
	if err != nil {
		return fail(it, err)
	}
	md, armored := msg.Details, msg.Armored
	added, err := r.pgpRecipients(md)
	if err != nil {
		return fail(it, err)
	}
	tmp, err := r.tempFile(it.Key)
	if err != nil {
		return fail(it, err)
	}
	defer cleanup(tmp)
	h := sha256.New()
	opts := pgp.EncryptOptions{Armor: armored, FileName: md.LiteralData.FileName}
	if md.LiteralData.Time > 0 {
		opts.ModTime = time.Unix(int64(md.LiteralData.Time), 0)
	}
	// Streams: decrypting and re-encrypting never hold the archive in memory.
	if err := pgp.Encrypt(tmp, io.TeeReader(md.UnverifiedBody, h), r.o.PGPRecipients, opts); err != nil {
		return fail(it, fmt.Errorf("pgp: %w", err)) // includes integrity failures of the original
	}
	if err := msg.Finish(); err != nil {
		return fail(it, err)
	}
	var note string
	if md.IsSigned {
		if md.SignatureError != nil && md.SignedBy != nil {
			return fail(it, fmt.Errorf("pgp: the message's signature is invalid (%v); not upgrading", md.SignatureError))
		}
		note = "upgraded; the original sender's signature cannot be carried over by re-encryption (countersign the plaintext or keep the original if the signature matters)"
	}
	if err := r.verifyPGP(tmp, h.Sum(nil)); err != nil {
		return fail(it, err)
	}
	dest := r.upgradeDest(it.Key)
	if err := r.replace(ctx, it, dest, tmp); err != nil {
		return fail(it, err)
	}
	it.Status, it.Output, it.Reason = StatusDone, r.st.URL(dest), joinNotes(note, added)
	return it
}

func joinNotes(notes ...string) string {
	var out []string
	for _, n := range notes {
		if n != "" {
			out = append(out, n)
		}
	}
	return strings.Join(out, "; ")
}

// once refuses a recipient named twice: counted twice, it would make up for
// a recipient of the original that is not carried over (QA MIG-3).
func once(seen map[string]bool, id, flag string) error {
	if seen[id] {
		return fmt.Errorf("migrate: the same key is given twice with %s: name one post-quantum key per recipient of the originals", flag)
	}
	seen[id] = true
	return nil
}

// moreRecipients notes when a file becomes readable by more keys than
// before: every file gets all the recipients given, so a file for one team
// can gain another team's key. Empty when the count does not grow.
func moreRecipients(had, will int) string {
	if will <= had {
		return ""
	}
	return fmt.Sprintf("now readable by %d keys, the original by %d: check that every recipient given should read this file", will, had)
}

// fewerRecipients explains why an upgrade that would drop recipients is
// refused, or returns "" when it may go ahead.
func (r *runner) fewerRecipients(had, will int, flag string) string {
	if had <= will || r.o.AllowFewerRecipients {
		return ""
	}
	return fmt.Sprintf("the original is encrypted to %d recipients and the upgrade to %d: name a post-quantum key for each with %s, or pass --allow-fewer-recipients to drop the others; left as it is", had, will, flag)
}

func (r *runner) upgradeDest(key string) string {
	if r.o.KeepOriginal {
		return pqName(key)
	}
	return key
}

// pqName inserts ".pq" before the last extension: b.tar.gpg -> b.tar.pq.gpg.
func pqName(key string) string {
	slash := strings.LastIndex(key, "/")
	dot := strings.LastIndex(key, ".")
	if dot <= slash+1 {
		return key + ".pq"
	}
	return key[:dot] + ".pq" + key[dot:]
}

// verifyPGP checks that the candidate is post-quantum and decrypts, with the
// keys given, to content with the expected hash.
func (r *runner) verifyPGP(f *os.File, want []byte) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	head := make([]byte, scan.HeadSize)
	n, _ := io.ReadFull(f, head)
	if !pgp.MessageIsPostQuantum(head[:n]) {
		return errors.New("verification failed: the new message is not post-quantum")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	md, err := pgp.Decrypt(f, r.o.PGPKeys)
	if err != nil {
		return fmt.Errorf("cannot verify the upgraded file: include the new post-quantum private key in --pgp-key (%v); original left untouched", err)
	}
	h := sha256.New()
	if _, err := io.Copy(h, md.UnverifiedBody); err != nil || !bytes.Equal(h.Sum(nil), want) {
		return errors.New("verification failed: content differs; original left untouched")
	}
	return nil
}

func formatName(f string) string {
	return map[string]string{policy.FormatRWP: "RWP", policy.FormatOpenPGP: "OpenPGP", policy.FormatAge: "age", policy.FormatCMS: "CMS", policy.FormatZip: "ZIP"}[f]
}

// planAgeUpgrade decides what to do with an age file under an age policy.
func (r *runner) planAgeUpgrade(ctx context.Context, it Item, head []byte) Item {
	if agex.IsPostQuantum(head) {
		it.Status, it.Action, it.Reason = StatusSkipped, ActionNone, "already post-quantum age"
		return it
	}
	if agex.IsPassphrase(head) {
		// It was planned, then failed: identities cannot open it (REM-8).
		it.Status, it.Action, it.Reason = StatusSkipped, ActionNone, PassphraseAgeNote
		return it
	}
	if r.o.KeepOriginal {
		if _, _, err := r.st.ReadHead(ctx, pqName(it.Key), 1); err == nil {
			it.Status, it.Action, it.Reason = StatusSkipped, ActionNone, "post-quantum copy already exists"
			return it
		}
	}
	it.Action = ActionUpgradeAge
	if len(r.o.AgeIdentities) == 0 {
		it.Status, it.Reason = StatusSkipped, "pass the current identity (--age-identity) to upgrade it"
		return it
	}
	if r.o.DryRun {
		// The upgrade's recipient check, from the header (QA MIG-14).
		added, err := r.ageRecipients(ctx, it.Key)
		if err != nil {
			return fail(it, err)
		}
		// The identities must open it: only the header is read (REM-9).
		src, err := r.st.Open(ctx, it.Key)
		if err != nil {
			return fail(it, err)
		}
		_, err = agex.Decrypt(src, r.o.AgeIdentities)
		src.Close()
		if err != nil {
			return fail(it, fmt.Errorf("age: cannot decrypt with the identities given: %w", err))
		}
		it.Status, it.Output, it.Reason = StatusPlanned, r.st.URL(r.upgradeDest(it.Key)), added
		return it
	}
	return r.written(ctx, r.upgradeAge(ctx, it))
}

// PassphraseAgeNote explains why passphrase-protected age files are left
// alone.
const PassphraseAgeNote = "passphrase-protected age file (scrypt): it has no public-key cryptography for a quantum computer to break, and it is not converted to recipient keys; left as it is"

// ageRecipients refuses an upgrade to fewer recipients than the age file's
// header names, and otherwise returns the note for one to more.
func (r *runner) ageRecipients(ctx context.Context, key string) (string, error) {
	head, _, err := r.st.ReadHead(ctx, key, 1<<20)
	if err != nil {
		return "", nil // the upgrade reports the read error
	}
	had := agex.RecipientCount(head)
	if msg := r.fewerRecipients(had, len(r.o.AgeRecipients), "--age-recipient"); msg != "" {
		return "", errors.New(msg)
	}
	return moreRecipients(had, len(r.o.AgeRecipients)), nil
}

// upgradeAge re-encrypts an age file to post-quantum recipients, streaming,
// and replaces it only after decrypting the result with the identities
// given and comparing the content hash.
func (r *runner) upgradeAge(ctx context.Context, it Item) Item {
	src, err := r.st.Open(ctx, it.Key)
	if err != nil {
		return fail(it, err)
	}
	defer src.Close()
	br := bufio.NewReader(src)
	peek, _ := br.Peek(64)
	armored := agex.IsArmored(peek)
	added, err := r.ageRecipients(ctx, it.Key)
	if err != nil {
		return fail(it, err)
	}
	plain, err := agex.Decrypt(br, r.o.AgeIdentities)
	if err != nil {
		return fail(it, fmt.Errorf("age: cannot decrypt with the identities given: %w", err))
	}
	tmp, err := r.tempFile(it.Key)
	if err != nil {
		return fail(it, err)
	}
	defer cleanup(tmp)
	h := sha256.New()
	if err := agex.Encrypt(tmp, io.TeeReader(plain, h), r.o.AgeRecipients, armored); err != nil {
		return fail(it, fmt.Errorf("age: %w", err)) // includes integrity failures of the original
	}
	want := h.Sum(nil)
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return fail(it, err)
	}
	head := make([]byte, 64*1024)
	n, _ := io.ReadFull(tmp, head)
	if !agex.IsPostQuantum(head[:n]) {
		return fail(it, errors.New("verification failed: the new file is not post-quantum"))
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return fail(it, err)
	}
	vr, err := agex.Decrypt(tmp, r.o.AgeIdentities)
	if err != nil {
		return fail(it, fmt.Errorf("cannot verify the upgraded file: include the new post-quantum identity in --age-identity (%v); original left untouched", err))
	}
	vh := sha256.New()
	if _, err := io.Copy(vh, vr); err != nil || !bytes.Equal(vh.Sum(nil), want) {
		return fail(it, errors.New("verification failed: content differs; original left untouched"))
	}
	dest := r.upgradeDest(it.Key)
	if err := r.replace(ctx, it, dest, tmp); err != nil {
		return fail(it, err)
	}
	it.Status, it.Output = StatusDone, r.st.URL(dest)
	it.Reason = joinNotes(it.Reason, added)
	return it
}

// ---------------------------------------------------------------- CMS

func (r *runner) planCMSUpgrade(ctx context.Context, it Item) Item {
	if r.o.KeepOriginal {
		if _, _, err := r.st.ReadHead(ctx, pqName(it.Key), 1); err == nil {
			it.Status, it.Action, it.Reason = StatusSkipped, ActionNone, "post-quantum copy already exists"
			return it
		}
	}
	it.Action = ActionUpgradeCMS
	if len(r.o.CMSKeys) == 0 {
		it.Status, it.Reason = StatusSkipped, "pass the current private key (--cms-key; cms_keys on an agent) to upgrade it"
		return it
	}
	if r.o.DryRun {
		// The upgrade's checks on the message (QA MIG-14).
		m, added, skip, err := r.cmsCheck(ctx, it.Key)
		switch {
		case err != nil:
			return fail(it, err)
		case skip != "":
			it.Status, it.Action, it.Reason = StatusSkipped, ActionNone, skip
			return it
		}
		it.Status, it.Output = StatusPlanned, r.st.URL(r.upgradeDest(it.Key))
		it.Reason = joinNotes("was "+strings.Join(m.Recipients(), ", "), added)
		return it
	}
	return r.written(ctx, r.upgradeCMS(ctx, it))
}

// readAll reads an object, refusing more than max bytes.
func (r *runner) readAll(ctx context.Context, key string, max int64) ([]byte, error) {
	src, err := r.st.Open(ctx, key)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	b, err := io.ReadAll(io.LimitReader(src, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("larger than %d bytes", max)
	}
	return b, nil
}

// cmsMessage is a parsed CMS message and its encoded form.
type cmsMessage struct {
	*cmsx.Message
	Data []byte
}

// cmsCheck reads and parses a CMS message and decides whether it is
// upgraded: skip says why not (already ML-KEM), err refuses it (fewer
// recipients), added notes more recipients.
func (r *runner) cmsCheck(ctx context.Context, key string) (m cmsMessage, added, skip string, err error) {
	data, err := r.readAll(ctx, key, cmsx.MaxSize)
	if err != nil {
		return m, "", "", err
	}
	msg, err := cmsx.Parse(data)
	if err != nil {
		return m, "", "", err
	}
	m = cmsMessage{msg, data}
	if msg.PostQuantum() {
		return m, "", "already ML-KEM (" + strings.Join(msg.Recipients(), ", ") + ")", nil
	}
	if s := r.fewerRecipients(len(msg.Recipients()), len(r.o.CMSRecipients), "--cms-recipient"); s != "" {
		return m, "", "", errors.New(s)
	}
	return m, moreRecipients(len(msg.Recipients()), len(r.o.CMSRecipients)), "", nil
}

// upgradeCMS re-encrypts a CMS message to ML-KEM recipients and replaces it
// after decrypting the result with the keys given and comparing content.
func (r *runner) upgradeCMS(ctx context.Context, it Item) Item {
	m, added, skip, err := r.cmsCheck(ctx, it.Key)
	switch {
	case err != nil:
		return fail(it, err)
	case skip != "":
		it.Status, it.Action, it.Reason = StatusSkipped, ActionNone, skip
		return it
	}
	out, content, err := cmsx.UpgradeWith(m.Data, r.o.CMSKeys, r.o.CMSRecipients, cmsx.Options{AuthAttrs: r.o.CMSAuthAttrs})
	if err != nil {
		return fail(it, fmt.Errorf("cms: cannot decrypt with the keys given: %w", err))
	}
	nm, err := cmsx.Parse(out)
	if err != nil || !nm.PostQuantum() {
		return fail(it, errors.New("verification failed: the new message is not ML-KEM only"))
	}
	back, _, err := nm.Decrypt(r.o.CMSKeys)
	if err != nil {
		return fail(it, fmt.Errorf("cannot verify the upgraded message: include the new ML-KEM private key in --cms-key (%v); original left untouched", err))
	}
	if !bytes.Equal(sha256Sum(back), sha256Sum(content)) {
		return fail(it, errors.New("verification failed: content differs; original left untouched"))
	}
	tmp, err := r.tempFile(it.Key)
	if err != nil {
		return fail(it, err)
	}
	defer cleanup(tmp)
	if _, err := tmp.Write(out); err != nil {
		return fail(it, err)
	}
	dest := r.upgradeDest(it.Key)
	if err := r.replace(ctx, it, dest, tmp); err != nil {
		return fail(it, err)
	}
	it.Status, it.Output = StatusDone, r.st.URL(dest)
	it.Reason = joinNotes("was "+strings.Join(m.Recipients(), ", "), added)
	return it
}

func sha256Sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

// ---------------------------------------------------------------- ZIP

func (r *runner) planZipUpgrade(ctx context.Context, it Item) Item {
	if r.o.KeepOriginal {
		if _, _, err := r.st.ReadHead(ctx, pqName(it.Key), 1); err == nil {
			it.Status, it.Action, it.Reason = StatusSkipped, ActionNone, "upgraded copy already exists"
			return it
		}
	}
	it.Action = ActionUpgradeZip
	if r.o.DryRun {
		// The upgrade's checks on the archive (QA MIG-14).
		src, size, done, err := r.zipSource(ctx, it.Key)
		if err != nil {
			return fail(it, err)
		}
		defer done()
		zr, err := zip.NewReader(src, size)
		if err != nil {
			return fail(it, fmt.Errorf("zip: %w", err))
		}
		if skip := r.zipSkip(zr); skip != "" {
			it.Status, it.Action, it.Reason = StatusSkipped, ActionNone, skip
			return it
		}
		if err := zipx.CheckLayout(src, size, zr); err != nil {
			return fail(it, err)
		}
		if err := zipx.CheckPassword(zr, r.o.ZipPassword); err != nil {
			// A wrong password used to be "planned" (REM-9).
			return fail(it, err)
		}
		it.Status, it.Output = StatusPlanned, r.st.URL(r.upgradeDest(it.Key))
		if len(r.o.ZipNewPassword) == 0 {
			r.noteZipSamePassword()
		}
		return it
	}
	return r.written(ctx, r.upgradeZip(ctx, it))
}

// zipSource gives random access to an archive: the store's open file when
// it is one, so no copy of the weakly encrypted original is written (QA
// MIG-11), otherwise a private staging copy. Call done when finished.
func (r *runner) zipSource(ctx context.Context, key string) (src io.ReaderAt, size int64, done func(), err error) {
	rc, err := r.st.Open(ctx, key)
	if err != nil {
		return nil, 0, nil, err
	}
	if f, ok := rc.(*os.File); ok {
		if st, err := f.Stat(); err == nil {
			return f, st.Size(), func() { f.Close() }, nil
		}
	}
	in, err := r.tempFile(key)
	if err != nil {
		rc.Close()
		return nil, 0, nil, err
	}
	size, err = io.Copy(in, rc)
	rc.Close()
	if err != nil {
		cleanup(in)
		return nil, 0, nil, err
	}
	return in, size, func() { cleanup(in) }, nil
}

func (r *runner) zipNewPassword() []byte {
	if len(r.o.ZipNewPassword) > 0 {
		return r.o.ZipNewPassword
	}
	return r.o.ZipPassword
}

// zipSkip says why an archive is left alone, or "" to upgrade it.
func (r *runner) zipSkip(zr *zip.Reader) string {
	if !zipx.Encrypted(zr) {
		return "no encrypted entries"
	}
	if !zipx.NeedsUpgrade(zr) && bytes.Equal(r.zipNewPassword(), r.o.ZipPassword) {
		return "already AES-256"
	}
	return ""
}

// upgradeZip re-encrypts a ZIP archive's encrypted entries with AES-256 and
// replaces it after decrypting every entry of the result and comparing
// content hashes. Archives with no encrypted entries are left alone.
func (r *runner) upgradeZip(ctx context.Context, it Item) Item {
	in, size, done, err := r.zipSource(ctx, it.Key)
	if err != nil {
		return fail(it, err)
	}
	defer done()
	zr, err := zip.NewReader(in, size)
	if err != nil {
		return fail(it, fmt.Errorf("zip: %w", err))
	}
	newPass := r.zipNewPassword()
	if skip := r.zipSkip(zr); skip != "" {
		it.Status, it.Action, it.Reason = StatusSkipped, ActionNone, skip
		return it
	}
	out, err := r.tempFile(it.Key)
	if err != nil {
		return fail(it, err)
	}
	defer cleanup(out)
	res, err := zipx.Upgrade(out, in, size, r.o.ZipPassword, newPass)
	if err != nil {
		return fail(it, err)
	}
	st, err := out.Stat()
	if err != nil {
		return fail(it, err)
	}
	if err := zipx.Verify(out, st.Size(), newPass, res.Contents); err != nil {
		return fail(it, fmt.Errorf("verification failed, original left untouched: %w", err))
	}
	dest := r.upgradeDest(it.Key)
	if err := r.replace(ctx, it, dest, out); err != nil {
		return fail(it, err)
	}
	kinds := map[string]int{}
	for _, k := range res.Before {
		kinds[k]++
	}
	var was []string
	for k, n := range kinds {
		was = append(was, fmt.Sprintf("%d %s", n, k))
	}
	sort.Strings(was)
	it.Status, it.Output = StatusDone, r.st.URL(dest)
	entries := "entries"
	if res.Upgraded == 1 {
		entries = "entry"
	}
	// TR-23: "(was ZipCrypto)" for one entry, "(before: 2 ZipCrypto,
	// 1 AES-128)" for several, not "(were 1 ZipCrypto)".
	before := "before: " + strings.Join(was, ", ")
	if len(res.Before) == 1 {
		for _, k := range res.Before {
			before = "was " + k
		}
	}
	it.Reason = fmt.Sprintf("%d %s re-encrypted with AES-256 (%s)", res.Upgraded, entries, before)
	if kinds[zipx.KindZipCrypto] > 0 && bytes.Equal(newPass, r.o.ZipPassword) {
		it.Reason += "; " + zipSamePasswordNote
		r.noteZipSamePassword()
	}
	return it
}

// zipSamePasswordNote explains why keeping the password weakens an archive
// upgraded from ZipCrypto (QA CRYPTO-8).
const zipSamePasswordNote = "the password is unchanged: anyone holding an old ZipCrypto copy (a backup, an earlier object version) can break it with known plaintext, often recover the password, and open the upgraded archive"

// ZipSamePasswordWarning is the report warning when archives upgraded from
// ZipCrypto keep their password.
const ZipSamePasswordWarning = "ZIP archives upgraded from ZipCrypto keep their current password, so a broken ZipCrypto copy (a backup, an earlier object version) can reveal the password that opens the upgraded archive: pass --zip-new-password-file (zip_new_password_file on an agent) to change it, and delete old copies"

func (r *runner) noteZipSamePassword() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.zipSamePassword = true
}
