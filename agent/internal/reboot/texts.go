package reboot

import (
	"fmt"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/desktop"
)

// catalog are the user-facing texts of plan M20 §6.5 in one language.
type catalog struct {
	noticeSummary  string
	noticeBody     string
	warningSummary string
	warningBody    func(at time.Time, deferralsLeft int) string
	// laterLabel is the button of a warning that can still be deferred.
	laterLabel string
}

// warningTime is the form of the restart time in a warning: the device's local date and time.
const warningTime = "2006-01-02 15:04"

// texts returns the catalog of lang (desktop.German or desktop.English); English for anything else.
func texts(lang string) catalog {
	if lang == desktop.German {
		return catalog{
			noticeSummary: "Paddock: Neustart erforderlich",
			noticeBody: "Es wurden Updates installiert, die einen Neustart benötigen. Bitte starten Sie dieses Gerät neu, " +
				"wenn es Ihnen passt.",
			warningSummary: "Paddock: Neustart geplant",
			laterLabel:     "Später",
			warningBody: func(at time.Time, left int) string {
				body := fmt.Sprintf("Dieses Gerät startet am %s neu, um die Installation von Updates abzuschließen. "+
					"Speichern Sie Ihre Arbeit.", at.Format(warningTime))
				if left > 0 {
					body += fmt.Sprintf(" Sie können den Neustart noch %d-mal verschieben.", left)
				}
				return body
			},
		}
	}
	return catalog{
		noticeSummary:  "Paddock: restart needed",
		noticeBody:     "Updates were installed that need a restart. Please restart this device when it suits you.",
		warningSummary: "Paddock: restart scheduled",
		laterLabel:     "Later",
		warningBody: func(at time.Time, left int) string {
			body := fmt.Sprintf("This device restarts on %s to finish installing updates. Save your work.", at.Format(warningTime))
			if left > 0 {
				body += fmt.Sprintf(" You can postpone %d more time(s).", left)
			}
			return body
		},
	}
}
