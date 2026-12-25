package analysis

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/darkace1998/FlowLens/internal/logging"
)

// webhookPayload is the JSON structure sent to the webhook URL.
type webhookPayload struct {
	Timestamp  time.Time         `json:"timestamp"`
	Advisories []webhookAdvisory `json:"advisories"`
}

type webhookAdvisory struct {
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Action      string `json:"action"`
}

// webhookClient is a shared HTTP client with conservative timeouts.
var webhookClient = &http.Client{
	Timeout: 10 * time.Second,
}

// sendWebhook sends new advisories to the configured webhook URL.
// It is a no-op if url is empty or advisories is empty.
func sendWebhook(webhookURL string, advisories []Advisory) {
	if webhookURL == "" || len(advisories) == 0 {
		return
	}

	payload := webhookPayload{
		Timestamp:  time.Now(),
		Advisories: make([]webhookAdvisory, len(advisories)),
	}
	for i, a := range advisories {
		payload.Advisories[i] = webhookAdvisory{
			Severity:    a.Severity.String(),
			Title:       a.Title,
			Description: a.Description,
			Action:      a.Action,
		}
	}

	body, err := json.Marshal(payload)
	if err != nil {
		logging.Default().Error("Webhook: failed to marshal payload: %v", err)
		return
	}

	target := webhookHost(webhookURL)
	resp, err := webhookClient.Post(webhookURL, "application/json", bytes.NewReader(body))
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err // the wrapper repeats the full URL
		}
		logging.Default().Warn("Webhook: POST to %s failed: %v", target, err)
		return
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			logging.Default().Warn("Webhook: failed to close response body: %v", err)
		}
	}()

	if resp.StatusCode >= 300 {
		logging.Default().Warn("Webhook: POST to %s returned status %d", target, resp.StatusCode)
	} else {
		logging.Default().Info("Webhook: sent %d advisory(ies) to %s (status %d)", len(advisories), target, resp.StatusCode)
	}
}

// webhookHost returns the part of a webhook URL that is safe to log. Services
// such as Slack and Discord put the secret token in the path.
func webhookHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(invalid URL)"
	}
	return u.Host
}
