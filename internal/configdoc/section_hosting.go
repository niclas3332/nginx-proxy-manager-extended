package configdoc

import "context"

// The hosting sections: sites (stage 1), apps (stage 1) and git sources (stage 3). Stubs: they export and plan
// nothing yet.

func exportSites(context.Context, *Exporter, *Doc) error { return nil }

func planSites(context.Context, *Planner, Doc) error { return nil }

func exportApps(context.Context, *Exporter, *Doc) error { return nil }

func planApps(context.Context, *Planner, Doc) error { return nil }

func exportGit(context.Context, *Exporter, *Doc) error { return nil }

func planGit(context.Context, *Planner, Doc) error { return nil }
