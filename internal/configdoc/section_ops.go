package configdoc

import "context"

// The operations sections: notifications (stage 5) and uptime monitors with status pages (stage 4). Stubs: they
// export and plan nothing yet.

func exportNotify(context.Context, *Exporter, *Doc) error { return nil }

func planNotify(context.Context, *Planner, Doc) error { return nil }

func exportUptime(context.Context, *Exporter, *Doc) error { return nil }

func planUptime(context.Context, *Planner, Doc) error { return nil }
