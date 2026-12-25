package web

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/darkace1998/FlowLens/internal/logging"
)

// FilterPreset represents a saved filter configuration
type FilterPreset struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Filters     string `json:"filters"` // URL-encoded query string
	CreatedAt   string `json:"created_at"`
}

const (
	// filterPresetsFile is the path to the filter presets storage file
	filterPresetsFile = "data/filter_presets.json"

	maxPresets       = 100
	maxPresetTextLen = 200  // characters in a name or description
	maxPresetFilters = 4096 // bytes of encoded filters
)

// presetsMu serializes access to the presets file.
var presetsMu sync.Mutex

// presetNotice is the message shown after a preset operation.
type presetNotice struct {
	Text  string
	Error bool
}

// presetNotices maps the "preset" query parameter to its message. The page shows
// only these texts, so a crafted link cannot put words into the UI.
var presetNotices = map[string]presetNotice{
	"saved":     {Text: "Preset saved."},
	"deleted":   {Text: "Preset deleted."},
	"name":      {Text: "A preset needs a name.", Error: true},
	"toolong":   {Text: "The preset's name, description or filters are too long.", Error: true},
	"empty":     {Text: "Apply at least one filter before saving a preset.", Error: true},
	"duplicate": {Text: "A preset with this name already exists.", Error: true},
	"limit":     {Text: "The maximum number of presets is reached. Delete one first.", Error: true},
	"notfound":  {Text: "Preset not found.", Error: true},
	"failed":    {Text: "The presets file could not be read or written. See the server log.", Error: true},
}

func redirectPreset(w http.ResponseWriter, r *http.Request, notice string) {
	http.Redirect(w, r, "/flows?preset="+notice, http.StatusSeeOther)
}

// handleSaveFilterPreset saves the submitted filters as a new preset.
func (s *Server) handleSaveFilterPreset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/flows", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		httpError(w, r, "Invalid form data", http.StatusBadRequest, err)
		return
	}

	preset := FilterPreset{
		Name:        strings.TrimSpace(r.Form.Get("name")),
		Description: strings.TrimSpace(r.Form.Get("description")),
		Filters:     newFlowFilter(r.Form, nil).params.Encode(),
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	switch {
	case preset.Name == "":
		redirectPreset(w, r, "name")
		return
	case preset.Filters == "":
		redirectPreset(w, r, "empty")
		return
	case len([]rune(preset.Name)) > maxPresetTextLen,
		len([]rune(preset.Description)) > maxPresetTextLen,
		len(preset.Filters) > maxPresetFilters:
		redirectPreset(w, r, "toolong")
		return
	}

	presetsMu.Lock()
	defer presetsMu.Unlock()

	// On a read error, stop: writing now would replace presets that may be
	// recoverable.
	presets, err := readFilterPresets()
	if err != nil {
		logging.Default().Error("Failed to load filter presets: %v", err)
		redirectPreset(w, r, "failed")
		return
	}
	if findPreset(presets, preset.Name) >= 0 {
		redirectPreset(w, r, "duplicate")
		return
	}
	if len(presets) >= maxPresets {
		redirectPreset(w, r, "limit")
		return
	}
	if err := writeFilterPresets(append(presets, preset)); err != nil {
		logging.Default().Error("Failed to save filter preset: %v", err)
		redirectPreset(w, r, "failed")
		return
	}
	redirectPreset(w, r, "saved")
}

// handleLoadFilterPreset redirects to the flow explorer with a preset's filters.
func (s *Server) handleLoadFilterPreset(w http.ResponseWriter, r *http.Request) {
	presetsMu.Lock()
	presets, err := readFilterPresets()
	presetsMu.Unlock()
	if err != nil {
		logging.Default().Error("Failed to load filter presets: %v", err)
		redirectPreset(w, r, "failed")
		return
	}
	i := findPreset(presets, r.URL.Query().Get("name"))
	if i < 0 {
		redirectPreset(w, r, "notfound")
		return
	}
	q, err := url.ParseQuery(presets[i].Filters)
	if err != nil {
		logging.Default().Error("Filter preset %q is damaged: %v", presets[i].Name, err)
		redirectPreset(w, r, "failed")
		return
	}
	http.Redirect(w, r, "/flows?"+newFlowFilter(q, nil).params.Encode(), http.StatusSeeOther)
}

// handleDeleteFilterPreset deletes a filter preset
func (s *Server) handleDeleteFilterPreset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/flows", http.StatusSeeOther)
		return
	}

	presetsMu.Lock()
	defer presetsMu.Unlock()

	presets, err := readFilterPresets()
	if err != nil {
		logging.Default().Error("Failed to load filter presets: %v", err)
		redirectPreset(w, r, "failed")
		return
	}
	i := findPreset(presets, r.FormValue("name"))
	if i < 0 {
		redirectPreset(w, r, "notfound")
		return
	}
	if err := writeFilterPresets(append(presets[:i], presets[i+1:]...)); err != nil {
		logging.Default().Error("Failed to delete filter preset: %v", err)
		redirectPreset(w, r, "failed")
		return
	}
	redirectPreset(w, r, "deleted")
}

// filterPresets returns the saved presets for display.
func (s *Server) filterPresets() []FilterPreset {
	presetsMu.Lock()
	defer presetsMu.Unlock()
	presets, err := readFilterPresets()
	if err != nil {
		logging.Default().Error("Failed to load filter presets: %v", err)
	}
	return presets
}

func findPreset(presets []FilterPreset, name string) int {
	for i, p := range presets {
		if p.Name == name {
			return i
		}
	}
	return -1
}

// readFilterPresets reads the presets file. The caller must hold presetsMu.
func readFilterPresets() ([]FilterPreset, error) {
	data, err := os.ReadFile(filterPresetsFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var presets []FilterPreset
	if err := json.Unmarshal(data, &presets); err != nil {
		return nil, err
	}
	return presets, nil
}

// writeFilterPresets replaces the presets file atomically, so a crash or a full
// disk leaves the old one intact. The caller must hold presetsMu.
func writeFilterPresets(presets []FilterPreset) error {
	data, err := json.MarshalIndent(presets, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(filterPresetsFile)
	if err = os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "filter_presets-*.tmp")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), filterPresetsFile)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}
