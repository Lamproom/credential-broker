package zone

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// GitHygiene summarizes work vs personal git identity and credential store checks.
type GitHygiene struct {
	OK                 bool     `json:"ok"`
	GitCredentialsFile bool     `json:"git_credentials_file"`
	StoreHelper        bool     `json:"store_helper"`
	IncludeIfCount     int      `json:"include_if_count"`
	WorkRepos          int      `json:"work_repos"`
	PersonalRepos      int      `json:"personal_repos"`
	LeakedRepos        []string `json:"leaked_repos,omitempty"`
	Issues             []string `json:"issues,omitempty"`
}

// InspectGitHygiene inspects ~/.git-credentials, ~/.gitconfig, and direct
// repositories under sitesDir without spawning git for each repo.
func InspectGitHygiene(home, sitesDir string) GitHygiene {
	h := GitHygiene{OK: true}
	if home == "" {
		return h
	}
	if _, err := os.Stat(filepath.Join(home, ".git-credentials")); err == nil {
		h.GitCredentialsFile = true
		h.OK = false
		h.Issues = append(h.Issues, "~/.git-credentials exists on disk (migrate to gh/glab keyring helpers and remove it)")
	}

	globalPath := filepath.Join(home, ".gitconfig")
	globalEmail, storeHelper, includeIfs := parseGlobalGitConfig(globalPath)
	h.StoreHelper = storeHelper
	h.IncludeIfCount = len(includeIfs)
	if storeHelper {
		h.OK = false
		h.Issues = append(h.Issues, "~/.gitconfig uses [credential] helper = store (plaintext storage)")
	}

	// Load email overrides from includeIf targets.
	type incRule struct {
		pattern string
		email   string
	}
	var rules []incRule
	for _, inc := range includeIfs {
		target := ExpandHome(inc.path, home)
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(globalPath), target)
		}
		email, _, _ := parseGlobalGitConfig(target)
		if email != "" {
			rules = append(rules, incRule{pattern: inc.cond, email: email})
		}
	}

	entries, err := os.ReadDir(sitesDir)
	if err != nil {
		return h
	}
	limit := min(len(entries), 200)
	for _, e := range entries[:limit] {
		if !e.IsDir() {
			continue
		}
		repo := filepath.Join(sitesDir, e.Name())
		_, gitCommon, err := FindGitRepo(repo)
		if err != nil || gitCommon == "" {
			continue
		}
		cfgPath := filepath.Join(gitCommon, "config")
		remotes := ParseGitConfigRemotes(cfgPath)
		if len(remotes) == 0 {
			continue
		}
		isWork := false
		for _, r := range remotes {
			if MatchRemote("gitlab.com/digitalturbine/**", r) {
				isWork = true
				break
			}
		}
		if isWork {
			h.WorkRepos++
		} else {
			h.PersonalRepos++
		}
		localEmail, _, _ := parseGlobalGitConfig(cfgPath)
		effective := localEmail
		if effective == "" {
			for _, rule := range rules {
				if matchIncludeIf(rule.pattern, remotes, repo, home) {
					effective = rule.email
				}
			}
		}
		if effective == "" {
			effective = globalEmail
		}
		em := strings.ToLower(effective)
		if isWork && !strings.HasSuffix(em, "@digitalturbine.com") {
			h.LeakedRepos = append(h.LeakedRepos, e.Name())
		} else if !isWork && strings.HasSuffix(em, "@digitalturbine.com") {
			h.LeakedRepos = append(h.LeakedRepos, e.Name())
		}
	}
	sort.Strings(h.LeakedRepos)
	if len(h.LeakedRepos) > 0 {
		h.OK = false
		h.Issues = append(h.Issues, "cross-zone git user.email on: "+strings.Join(h.LeakedRepos, ", "))
	}
	return h
}

type includeIfEntry struct {
	cond string
	path string
}

func parseGlobalGitConfig(cfgPath string) (email string, storeHelper bool, includes []includeIfEntry) {
	f, err := os.Open(cfgPath)
	if err != nil {
		return "", false, nil
	}
	defer f.Close()
	var sec, incCond string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			header := strings.TrimSpace(line[1 : len(line)-1])
			lower := strings.ToLower(header)
			incCond = ""
			switch {
			case lower == "user":
				sec = "user"
			case lower == "credential":
				sec = "credential"
			case strings.HasPrefix(lower, "includeif "):
				sec = "includeif"
				rest := strings.TrimSpace(header[len("includeif "):])
				incCond = strings.Trim(rest, `"`)
			default:
				sec = lower
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch sec {
		case "user":
			if key == "email" && val != "" {
				email = val
			}
		case "credential":
			if key == "helper" && strings.EqualFold(val, "store") {
				storeHelper = true
			}
		case "includeif":
			if key == "path" && incCond != "" && val != "" {
				includes = append(includes, includeIfEntry{cond: incCond, path: val})
			}
		}
	}
	return email, storeHelper, includes
}

func matchIncludeIf(cond string, remotes []string, repo, home string) bool {
	if pat, ok := strings.CutPrefix(cond, "hasconfig:remote.*.url:"); ok {
		for _, r := range remotes {
			if MatchRemote(pat, r) {
				return true
			}
		}
		return false
	}
	if dir, ok := strings.CutPrefix(cond, "gitdir:"); ok {
		return pathWithin(repo, ExpandHome(strings.TrimSuffix(dir, "/"), home))
	}
	if dir, ok := strings.CutPrefix(cond, "gitdir/i:"); ok {
		return pathWithin(strings.ToLower(repo), strings.ToLower(ExpandHome(strings.TrimSuffix(dir, "/"), home)))
	}
	return false
}
