// SPDX-License-Identifier: FSL-1.1-ALv2

package tickets

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Wanted is one ticket that should exist: its content, and how much work
// it describes (zero closes it).
type Wanted struct {
	Content Content
	Name    string // what the ticket is about, for actions and notes
	Work    int    // items of work on the ticket; 0 means resolved
	What    string // the unit of work, for notes: "change(s)"
}

// SyncContents brings tickets with a common key prefix in line with a list
// of wanted tickets: create what is missing, update what changed (by
// digest), close what is resolved, and close tickets this sync opened
// before whose key no longer appears. It is the general form of SyncGroups,
// for ticket streams other than the migration plan (the crypto-agility
// drill). st holds only this stream's keys.
func SyncContents(ctx context.Context, tr Tracker, wanted []Wanted, st State, o Options) ([]Action, error) {
	if o.MaxNew <= 0 {
		o.MaxNew = 25
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	stamp := o.Now.UTC().Format("2006-01-02")
	var actions []Action
	created := 0
	current := map[string]bool{}
	for _, w := range wanted {
		current[w.Content.Key] = true
	}
	for _, w := range wanted {
		c := w.Content
		what := w.What
		if what == "" {
			what = "item(s)"
		}
		a := Action{Key: c.Key, System: w.Name, Summary: c.Summary}
		t, err := tr.Find(ctx, c.Key)
		if err != nil {
			return actions, fmt.Errorf("%s: finding %s: %w", tr.Name(), c.Key, err)
		}
		if t != nil {
			a.Ticket, a.URL = t.Ref, t.URL
		}
		last := st[c.Key]
		switch {
		case w.Work == 0 && (t == nil || !t.Open):
			continue
		case w.Work == 0:
			a.Kind, a.Reason = "close", "nothing left to change"
			if !o.DryRun {
				err = tr.Close(ctx, t, fmt.Sprintf("Rewrap: resolved automatically (%s): nothing left to change for %s.", stamp, w.Name))
			}
		case t == nil || !t.Open:
			if created >= o.MaxNew {
				a.Kind, a.Reason = "skip", fmt.Sprintf("more than %d new tickets in one sync; the rest open next time", o.MaxNew)
				break
			}
			created++
			a.Kind, a.Reason = "create", fmt.Sprintf("%d %s", w.Work, what)
			if t != nil {
				a.Kind, a.Reason = "reopen", fmt.Sprintf("%s was closed, but %d %s remain", t.Ref, w.Work, what)
				c.Body = fmt.Sprintf("Follows %s, which was closed while work remained.\n\n", t.Ref) + c.Body
			}
			if !o.DryRun {
				var nt *Ticket
				if nt, err = tr.Create(ctx, c); err == nil {
					a.Ticket, a.URL = nt.Ref, nt.URL
					st[c.Key] = StateEntry{Ticket: nt.Ref, Digest: c.Digest, Synced: o.Now}
				}
			}
		case last.Digest == c.Digest && last.Ticket == t.Ref, t.Digest != "" && t.Digest == c.Digest:
			continue
		default:
			a.Kind, a.Reason = "update", fmt.Sprintf("changed: now %d %s", w.Work, what)
			if !o.DryRun {
				if err = tr.Update(ctx, t, c, fmt.Sprintf("Rewrap: changed (%s): %d %s now.", stamp, w.Work, what)); err == nil {
					st[c.Key] = StateEntry{Ticket: t.Ref, Digest: c.Digest, Synced: o.Now}
				}
			}
		}
		if err != nil {
			a.Error = err.Error()
		}
		if a.Kind == "close" && err == nil && !o.DryRun {
			delete(st, c.Key)
		}
		actions = append(actions, a)
	}
	var orphans []string
	for key := range st {
		if !current[key] {
			orphans = append(orphans, key)
		}
	}
	sort.Strings(orphans)
	for _, key := range orphans {
		t, err := tr.Find(ctx, key)
		if err != nil {
			return actions, fmt.Errorf("%s: finding %s: %w", tr.Name(), key, err)
		}
		if t == nil || !t.Open {
			if !o.DryRun {
				delete(st, key)
			}
			continue
		}
		name := key[strings.LastIndex(key, ":")+1:]
		a := Action{Kind: "close", Key: key, System: name, Ticket: t.Ref, URL: t.URL, Reason: "no longer part of this list"}
		if !o.DryRun {
			if err := tr.Close(ctx, t, fmt.Sprintf("Rewrap: resolved automatically (%s): %s no longer has work in this list.", stamp, name)); err != nil {
				a.Error = err.Error()
			} else {
				delete(st, key)
			}
		}
		actions = append(actions, a)
	}
	return actions, nil
}
