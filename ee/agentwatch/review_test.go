// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/server"
	"github.com/miteshpant/rewrap/server/servertest"
)

// Review SRV-9: alert URLs hold credentials (a Slack webhook URL is its own
// token). They are stored sealed, as a tracker's token is, and URLs an
// earlier version stored in the clear are sealed when the server starts.
func TestAlertURLsAreStoredSealed(t *testing.T) {
	db, key := servertest.DB(t)
	s, err := server.New(server.Config{DBPath: db, AuditKeyFile: key, AdminToken: "admin-token"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const slack = "https://hooks.slack.com/services/T0/B0/secret-part"
	// As stored by an earlier version.
	s.SetSetting(alertsKey, `{"webhook_url":"https://siem.example.com/hook","slack_webhook_url":"`+slack+`","min_severity":"critical"}`)
	x := &Extension{}
	if err := s.Use(x); err != nil {
		t.Fatal(err)
	}
	raw, _ := s.Setting(alertsKey)
	if strings.Contains(raw, "hooks.slack.com") || strings.Contains(raw, "siem.example.com") || !strings.Contains(raw, `"sealed"`) {
		t.Fatalf("stored settings hold the URLs in the clear: %s", raw)
	}
	got := x.alertSettings()
	if got.SlackURL != slack || got.WebhookURL != "https://siem.example.com/hook" || got.MinSeverity != "critical" {
		t.Fatalf("settings after sealing: %+v", got)
	}
	if err := x.saveAlertSettings(AlertSettings{SlackURL: slack + "2", MinSeverity: "high"}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := s.Setting(alertsKey); strings.Contains(raw, "secret-part") {
		t.Fatalf("saved settings hold a URL in the clear: %s", raw)
	}
	if got := x.alertSettings(); got.SlackURL != slack+"2" || got.WebhookURL != "" {
		t.Fatalf("saved settings: %+v", got)
	}
}
