package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dodotop/route-rules/internal/assert"
	"github.com/dodotop/route-rules/internal/autoproxy"
	"github.com/dodotop/route-rules/internal/compiler"
	"github.com/dodotop/route-rules/internal/config"
	"github.com/dodotop/route-rules/internal/fetch"
	"github.com/dodotop/route-rules/internal/listadapter"
	"github.com/dodotop/route-rules/internal/model"
	"github.com/dodotop/route-rules/internal/normalize"
	"github.com/dodotop/route-rules/internal/pipeline"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	sub := os.Args[1]
	var err error
	switch sub {
	case "validate":
		err = cmdValidate(os.Args[2:])
	case "build":
		err = cmdBuild(os.Args[2:])
	case "test-assertions":
		err = cmdAssertions(os.Args[2:])
	case "fetch":
		err = cmdFetch(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: route-rules <validate|build|test-assertions|fetch> [flags]")
}

type commonFlags struct {
	root      string
	gfwlist   string
	fetchDir  string
	skipLists bool
}

func registerCommon(fs *flag.FlagSet) *commonFlags {
	c := &commonFlags{}
	fs.StringVar(&c.root, "root", ".", "repository root containing rules/, sources/, tests/")
	fs.StringVar(&c.gfwlist, "gfwlist", "", "path to local gfwlist list.txt (optional, offline input)")
	fs.StringVar(&c.fetchDir, "fetch-dir", "", "optional directory containing fetched external upstream inputs (overrides repo fixtures)")
	fs.BoolVar(&c.skipLists, "skip-lists", false, "skip external upstream .list adapters in sources.yaml (local-only build)")
	return c
}

func loadSnapshot(c *commonFlags) (*model.Snapshot, error) {
	sources, sourceList, views, err := config.LoadSources(filepath.Join(c.root, "sources", "sources.yaml"))
	if err != nil {
		return nil, err
	}

	var localEntries, mergeEntries, tagOnlyEntries []model.RuleEntry
	var findings []model.Finding
	var stats model.Stats

	gfwPath := c.gfwlist
	if gfwPath == "" && c.fetchDir != "" {
		cand := filepath.Join(c.fetchDir, "gfwlist", "list.txt")
		if _, err := os.Stat(cand); err == nil {
			gfwPath = cand
		}
	}
	if gfwPath != "" {
		if _, ok := sources["gfwlist"]; !ok {
			return nil, fmt.Errorf("sources.yaml does not define source %q", "gfwlist")
		}
		gfwRes, err := autoproxy.ParseFile(gfwPath, "gfwlist")
		if err != nil {
			return nil, err
		}
		mergeEntries = append(mergeEntries, gfwRes.Entries...)
		findings = append(findings, gfwRes.Findings...)
		stats.GFWListTotalLines += gfwRes.Stats.GFWListTotalLines
		stats.GFWListAccepted += gfwRes.Stats.GFWListAccepted
		stats.GFWListExceptionAccepted += gfwRes.Stats.GFWListExceptionAccepted
		stats.GFWListSkippedRegex += gfwRes.Stats.GFWListSkippedRegex
		stats.GFWListSkippedWild += gfwRes.Stats.GFWListSkippedWild
		stats.GFWListLoggedExcept += gfwRes.Stats.GFWListLoggedExcept
		stats.GFWListURLExtracted += gfwRes.Stats.GFWListURLExtracted
		stats.GFWListSharedFlag += gfwRes.Stats.GFWListSharedFlag
		stats.GFWListSkippedOther += gfwRes.Stats.GFWListSkippedOther
	}

	for _, src := range sourceList {
		if c.skipLists && !src.Local {
			continue
		}
		for _, lc := range src.Lists {
			if lc.Path == "" {
				continue
			}
			tags, err := normalize.ParseTagSlice(lc.Tags)
			if err != nil {
				return nil, fmt.Errorf("source %q list %q: %w", src.Name, lc.Path, err)
			}
			listPath := lc.Path
			if !filepath.IsAbs(listPath) {
				if !src.Local && c.fetchDir != "" {
					listPath = filepath.Join(c.fetchDir, listPath)
				} else {
					listPath = filepath.Join(c.root, listPath)
				}
			}
			res, err := listadapter.ParseFile(listPath, listadapter.Options{
				SourceName:   src.Name,
				OriginName:   filepath.ToSlash(lc.Path),
				Format:       lc.Format,
				Mode:         lc.Mode,
				Strict:       src.Local || lc.Strict,
				Tags:         tags,
				Exclude:      lc.Exclude,
				IncludeAttrs:   lc.IncludeAttrs,
				ExcludeAttrs:   lc.ExcludeAttrs,
				ExpandIncludes: lc.ExpandIncludes,
			})
			if err != nil {
				return nil, fmt.Errorf("source %q list %q: %w", src.Name, lc.Path, err)
			}
			if src.Local {
				localEntries = append(localEntries, res.MergeEntries...)
			} else {
				mergeEntries = append(mergeEntries, res.MergeEntries...)
				stats.ListRulesAccepted += res.Stats.ListRulesAccepted
			}
			tagOnlyEntries = append(tagOnlyEntries, res.TagOnlyEntries...)
			findings = append(findings, res.Findings...)
			stats.ListRulesSkipped += res.Stats.ListRulesSkipped
			stats.ListRulesExcluded += res.Stats.ListRulesExcluded
		}
	}

	return pipeline.Build(pipeline.Input{
		Sources:        sources,
		Views:          views,
		LocalEntries:   localEntries,
		MergeEntries:   mergeEntries,
		TagOnlyEntries: tagOnlyEntries,
		Findings:       findings,
		Stats:          stats,
	})
}

func cmdValidate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	c := registerCommon(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	snap, err := loadSnapshot(c)
	if err != nil {
		return err
	}
	fmt.Printf("ok: local=%d pool=%d views=%d gfwlist_accepted=%d exceptions_accepted=%d list_accepted=%d list_skipped=%d inherited_tags=%d status_conflicts=%d\n",
		snap.Stats.LocalRules,
		snap.Stats.PoolRules,
		len(snap.Rulesets),
		snap.Stats.GFWListAccepted,
		snap.Stats.GFWListExceptionAccepted,
		snap.Stats.ListRulesAccepted,
		snap.Stats.ListRulesSkipped,
		snap.Stats.InheritedTags,
		snap.Stats.StatusConflicts,
	)
	return nil
}

func cmdBuild(args []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	c := registerCommon(fs)
	outDir := fs.String("out", "dist", "output directory for compiled artifacts")
	requireCompilers := fs.Bool("require-compilers", false, "fail if mihomo or sing-box is missing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	snap, err := loadSnapshot(c)
	if err != nil {
		return err
	}
	report, err := compiler.BuildArtifacts(snap, compiler.Options{
		OutDir:           *outDir,
		RequireCompilers: *requireCompilers,
	})
	if err != nil {
		return err
	}
	fmt.Printf("built %d views into %s (artifacts=%d, mihomo=%s, sing-box=%s, surge=%s, surge-cli=%s)\n",
		len(report.Views),
		*outDir,
		len(report.Artifacts),
		report.Compilers.Mihomo,
		report.Compilers.SingBox,
		report.Compilers.SurgeValidator,
		report.Compilers.SurgeCLIProfile,
	)
	fmt.Printf("stats: local=%d pool=%d gfwlist=%d exceptions=%d list_accepted=%d list_skipped=%d list_excluded=%d tag_only_stamped=%d tag_only_ignored=%d conflicts=%d inherited=%d subsumed=%d cidr_merged=%d\n",
		report.Stats.LocalRules,
		report.Stats.PoolRules,
		report.Stats.GFWListAccepted,
		report.Stats.GFWListExceptionAccepted,
		report.Stats.ListRulesAccepted,
		report.Stats.ListRulesSkipped,
		report.Stats.ListRulesExcluded,
		report.Stats.TagOnlyStamped,
		report.Stats.TagOnlyIgnored,
		report.Stats.StatusConflicts,
		report.Stats.InheritedTags,
		report.Stats.Subsumed,
		report.Stats.CIDRMerged,
	)
	return nil
}

func cmdAssertions(args []string) error {
	fs := flag.NewFlagSet("test-assertions", flag.ExitOnError)
	c := registerCommon(fs)
	assertPath := fs.String("file", "", "path to assertions.tsv (default: <root>/tests/assertions.tsv)")
	distDir := fs.String("dist", "", "optional dist directory for sing-box binary cross-check")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *assertPath == "" {
		*assertPath = filepath.Join(c.root, "tests", "assertions.tsv")
	}
	snap, err := loadSnapshot(c)
	if err != nil {
		return err
	}
	assertions, err := assert.Load(*assertPath)
	if err != nil {
		return err
	}
	binChecked, err := assert.Verify(assertions, snap, *distDir, *distDir != "")
	if err != nil {
		return err
	}
	fmt.Printf("ok: %d assertions passed (%d cross-checked against sing-box .srs)\n", len(assertions), binChecked)
	return nil
}

func cmdFetch(args []string) error {
	fs := flag.NewFlagSet("fetch", flag.ExitOnError)
	root := fs.String("root", ".", "repository root containing sources/sources.yaml")
	outDir := fs.String("out", "", "target directory outside repo for fetched upstream inputs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *outDir == "" {
		return fmt.Errorf("--out is required")
	}
	_, sourceList, _, err := config.LoadSources(filepath.Join(*root, "sources", "sources.yaml"))
	if err != nil {
		return err
	}
	n, err := fetch.All(sourceList, *outDir, nil)
	if err != nil {
		return err
	}
	fmt.Printf("fetched %d upstream files into %s\n", n, *outDir)
	return nil
}
