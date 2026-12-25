package debrepo

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"go.vitalvas.com/gokit/xconfig"

	"go.vitalvas.com/repomgr/internal/debfile"
	"go.vitalvas.com/repomgr/internal/repofs"
)

type repoConfig struct {
	Origin      string                 `yaml:"origin"`
	Label       string                 `yaml:"label"`
	Description string                 `yaml:"description"`
	Suites      map[string]suiteConfig `yaml:"suites"`
}

type suiteConfig struct {
	Suite         string   `yaml:"suite"`
	Version       string   `yaml:"version"`
	Components    []string `yaml:"components"`
	Architectures []string `yaml:"architectures"`
}

// seedIndexes gives every component, from pool packages or repo.yaml, an index
// for each supported architecture, so apt finds every architecture it asks for.
func (c repoConfig) seedIndexes(indexes map[indexKey][]indexEntry) {
	components := make(map[indexKey]bool)

	for key := range indexes {
		components[indexKey{suite: key.suite, component: key.component}] = true
	}

	for suite, s := range c.Suites {
		for _, component := range s.Components {
			components[indexKey{suite: suite, component: component}] = true
		}
	}

	for sc := range components {
		for _, arch := range debfile.Architectures {
			key := indexKey{suite: sc.suite, component: sc.component, arch: arch}

			_, ok := indexes[key]
			if !ok {
				indexes[key] = nil
			}
		}
	}
}

func validateDeclared(name string, s suiteConfig) error {
	if len(s.Components) == 0 && len(s.Architectures) == 0 {
		return nil
	}

	err := repofs.CheckName("suite", name)
	if err != nil {
		return fmt.Errorf("suites.%s: %w", name, err)
	}

	for _, component := range s.Components {
		err = repofs.CheckName("component", component)
		if err != nil {
			return fmt.Errorf("suites.%s.components: %w", name, err)
		}
	}

	for _, arch := range s.Architectures {
		if !slices.Contains(debfile.Architectures, arch) {
			return fmt.Errorf("suites.%s.architectures: unsupported architecture %q", name, arch)
		}
	}

	return nil
}

func loadRepoConfig(path string) (repoConfig, error) {
	var cfg repoConfig

	err := xconfig.Load(&cfg, xconfig.WithFiles(path), xconfig.WithStrict(true))
	if err != nil && !errors.Is(err, io.EOF) {
		return repoConfig{}, fmt.Errorf("load %s: %w", path, err)
	}

	err = cfg.validate()
	if err != nil {
		return repoConfig{}, fmt.Errorf("validate %s: %w", path, err)
	}

	return cfg, nil
}

func (c repoConfig) suiteName(codename string) string {
	return cmp.Or(c.Suites[codename].Suite, codename)
}

type configField struct {
	name  string
	value string
}

func (c repoConfig) validate() error {
	fields := make([]configField, 0, 3+2*len(c.Suites))
	fields = append(fields,
		configField{"origin", c.Origin},
		configField{"label", c.Label},
		configField{"description", c.Description},
	)

	for _, name := range slices.Sorted(maps.Keys(c.Suites)) {
		fields = append(fields,
			configField{fmt.Sprintf("suites.%s.suite", name), c.Suites[name].Suite},
			configField{fmt.Sprintf("suites.%s.version", name), c.Suites[name].Version},
		)
	}

	for _, f := range fields {
		if strings.ContainsAny(f.value, "\r\n") {
			return fmt.Errorf("field %s contains a line break", f.name)
		}
	}

	for _, name := range slices.Sorted(maps.Keys(c.Suites)) {
		err := validateDeclared(name, c.Suites[name])
		if err != nil {
			return err
		}
	}

	return nil
}
