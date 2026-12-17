// Package catalog exposes registered applications and read-only Deployment observations.
package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

type Image struct {
	Component string `json:"component"`
	Image     string `json:"image"`
}
type Helm struct {
	OCIRef           string `json:"oci_ref"`
	ChartName        string `json:"chart_name"`
	ChartVersion     string `json:"chart_version"`
	ManifestDigest   string `json:"manifest_digest"`
	PackageDigest    string `json:"package_digest"`
	PackageSizeBytes int64  `json:"package_size_bytes"`
	TargetNamespace  string `json:"target_namespace"`
	ReleaseName      string `json:"release_name"`
	ValuesSource     string `json:"values_source"`
}
type Entry struct {
	DatabaseTasks  bool     `json:"databaseTasks,omitempty"`
	AppID          string   `json:"app_id"`
	DisplayName    string   `json:"display_name"`
	GroupID        string   `json:"group_id"`
	Brand          string   `json:"brand"`
	SortOrder      *int     `json:"sort_order,omitempty"`
	IconRef        string   `json:"icon_ref,omitempty"`
	Description    string   `json:"description,omitempty"`
	Capabilities   []string `json:"capabilities,omitempty"`
	DisabledReason string   `json:"disabled_reason,omitempty"`
	Helm           *Helm    `json:"helm,omitempty"`
	Models         []string `json:"models"`
	Source         string   `json:"source"`
	Namespace      string   `json:"namespace"`
	WorkloadName   string   `json:"workload_name"`
	Version        string   `json:"version"`
	Images         []Image  `json:"images"`
}
type Observation struct {
	UID              string            `json:"uid,omitempty"`
	ManagementStatus string            `json:"management_status,omitempty"`
	Ownership        map[string]string `json:"-"`
	State            string            `json:"state"`
	Reason           string            `json:"reason"`
	ObservedAt       time.Time         `json:"observed_at"`
	Desired          *int32            `json:"desired_replicas"`
	Ready            *int32            `json:"ready_replicas"`
	Images           []Image           `json:"images"`
}
type Item struct {
	Entry
	ModelStatus string      `json:"model_status"`
	Deployment  Observation `json:"deployment"`
}
type List struct {
	RequestID  string  `json:"request_id"`
	StationID  string  `json:"station_id"`
	Items      []Item  `json:"items"`
	NextCursor *string `json:"next_cursor"`
}
type Detail struct {
	RequestID string `json:"request_id"`
	StationID string `json:"station_id"`
	App       Item   `json:"app"`
}
type Reader interface {
	Observe(context.Context, Entry) Observation
}
type Service struct {
	mu           sync.RWMutex
	entries      []Entry
	reader       Reader
	discoverer   Discoverer
	marketCfg    *MarketConfig
	marketETag   string
	versionCache map[string]marketAppVersion
	// versionMiss remembers failed market lookups until the stored time so
	// AppCenter facts do not repeat cross-region requests on every read.
	versionMiss map[string]time.Time
	studioCache map[string]StudioResolution
	studioMiss  map[string]time.Time
	now         func() time.Time
}

func (s *Service) setEntries(entries []Entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = entries
}

// Entry returns registered release metadata without observing any workload.
func (s *Service) Entry(id string) (Entry, bool) {
	for _, entry := range s.Entries() {
		if entry.AppID == id {
			return entry, true
		}
	}
	return Entry{}, false
}

// Entries returns only trusted local metadata. It never calls discovery or a
// workload reader and does not expose mutable slices from the loaded registry.
func (s *Service) Entries() []Entry {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	entries := make([]Entry, len(s.entries))
	for i, entry := range s.entries {
		if entry.SortOrder != nil {
			so := *entry.SortOrder
			entry.SortOrder = &so
		}
		entry.Models = append([]string{}, entry.Models...)
		if entry.Capabilities != nil {
			entry.Capabilities = append([]string{}, entry.Capabilities...)
		}
		entry.Images = append([]Image{}, entry.Images...)
		if entry.Helm != nil {
			cp := *entry.Helm
			entry.Helm = &cp
		}
		entries[i] = entry
	}
	return entries
}

// RegisteredAppIDs reads the trusted in-process configuration only. It must
// never invoke workload discovery while seeding the Core state read model.
func (s *Service) RegisteredAppIDs() []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := make([]string, 0, len(s.entries))
	for _, entry := range s.entries {
		ids = append(ids, entry.AppID)
	}
	return ids
}

var dnsName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
var version = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
var digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

func Load(path string, reader Reader) (*Service, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("catalog file unavailable")
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 2<<20))
	d.DisallowUnknownFields()
	var entries []Entry
	if d.Decode(&entries) != nil || len(entries) == 0 || len(entries) > 100 {
		return nil, errors.New("invalid catalog")
	}
	if d.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid catalog trailing data")
	}
	ids, targets := map[string]bool{}, map[string]bool{}
	for _, e := range entries {
		target := e.Namespace + "/" + e.WorkloadName
		if !dnsName.MatchString(e.AppID) || len(e.AppID) > 63 || !dnsName.MatchString(e.Namespace) || len(e.Namespace) > 63 || !dnsName.MatchString(e.WorkloadName) || len(e.WorkloadName) > 63 || e.DisplayName == "" || !ValidGroup(e.GroupID) || (e.SortOrder != nil && (*e.SortOrder < 0 || *e.SortOrder > 1000000)) || (e.Version != "" && !version.MatchString(e.Version)) || (e.Version == "" && e.DisabledReason == "") || !ValidBrand(e.Brand) || e.Models == nil || len(e.Images) == 0 || !strings.HasPrefix(e.Source, "deploys/") || strings.Contains(e.Source, "..") || ids[e.AppID] || targets[target] {
			return nil, errors.New("invalid catalog entry")
		}
		for _, im := range e.Images {
			if im.Component == "" || im.Image == "" {
				return nil, errors.New("invalid catalog image")
			}
		}
		ids[e.AppID] = true
		targets[target] = true
	}
	var disc Discoverer
	if d, ok := reader.(Discoverer); ok {
		disc = d
	}
	return &Service{entries: entries, reader: reader, discoverer: disc}, nil
}
func ValidGroup(group string) bool {
	return group == "image" || group == "music" || group == "video" || group == "channel" || group == "system" || group == "desktop" || group == "blender"
}
func ValidBrand(brand string) bool {
	return brand == "vf" || brand == "minimax" || brand == "github" || brand == "blender" || brand == "comfyui"
}
func (s *Service) observe(ctx context.Context, e Entry) Item {
	obs := Observation{State: "unknown", Reason: "unavailable", ObservedAt: time.Now().UTC(), Images: []Image{}}
	if s.reader != nil {
		obs = s.reader.Observe(ctx, e)
	}
	model := "unknown"
	if len(e.Models) == 0 {
		model = "not_required"
	}
	return Item{e, model, obs}
}
func (s *Service) List(ctx context.Context, group string) []Item {
	entries := []Entry{}
	for _, e := range s.Entries() {
		if group == "" || e.GroupID == group {
			entries = append(entries, e)
		}
	}
	out := make([]Item, len(entries))
	var wg sync.WaitGroup
	jobs := make(chan int)
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				out[i] = s.observe(ctx, entries[i])
			}
		}()
	}
	for i := range entries {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	if s.discoverer != nil {
		dynamicItems, err := s.discoverer.Discover(ctx)
		if err == nil && len(dynamicItems) > 0 {
			seen := make(map[string]int, len(out))
			for idx, it := range out {
				seen[it.AppID] = idx
			}
			for _, dyn := range dynamicItems {
				if idx, exists := seen[dyn.AppID]; exists {
					if out[idx].Deployment.State == "not_installed" || out[idx].Deployment.State == "unknown" {
						out[idx].Deployment = dyn.Deployment
					}
				} else if group == "" || dyn.GroupID == group {
					seen[dyn.AppID] = len(out)
					out = append(out, dyn)
				}
			}
		}
	}

	return out
}
func (s *Service) Get(ctx context.Context, id string) (Item, bool) {
	for _, e := range s.Entries() {
		if e.AppID == id {
			it := s.observe(ctx, e)
			if (it.Deployment.State == "not_installed" || it.Deployment.State == "unknown") && s.discoverer != nil {
				if dyns, err := s.discoverer.Discover(ctx); err == nil {
					for _, d := range dyns {
						if d.AppID == id {
							it.Deployment = d.Deployment
							break
						}
					}
				}
			}
			return it, true
		}
	}
	if s.discoverer != nil {
		if dyns, err := s.discoverer.Discover(ctx); err == nil {
			for _, d := range dyns {
				if d.AppID == id {
					return d, true
				}
			}
		}
	}
	return Item{}, false
}

// ProjectManagement scopes workload ownership to the authenticated station/organization.
func (i *Item) ProjectManagement(station, org string) {
	d := &i.Deployment
	d.ManagementStatus = "unknown"
	if d.UID == "" {
		return
	}
	d.ManagementStatus = "unmanaged"
	for key := range d.Ownership {
		if strings.HasPrefix(key, "station.verdantflare.com/") {
			d.ManagementStatus = "foreign"
			break
		}
	}
	if d.Ownership["station.verdantflare.com/station-id"] == station && d.Ownership["station.verdantflare.com/organization-id"] == org && d.Ownership["station.verdantflare.com/app-id"] == i.AppID && d.Ownership["station.verdantflare.com/template-hash"] != "" {
		d.ManagementStatus = "managed"
	}
}
