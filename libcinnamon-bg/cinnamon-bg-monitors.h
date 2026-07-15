#pragma once

#include <gio/gio.h>
#include "cinnamon-bg-monitor-info.h"

G_BEGIN_DECLS

#define CINNAMON_TYPE_BG_MONITORS (cinnamon_bg_monitors_get_type ())
G_DECLARE_FINAL_TYPE (CinnamonBgMonitors, cinnamon_bg_monitors, CINNAMON, BG_MONITORS, GObject)

CinnamonBgMonitors *cinnamon_bg_monitors_new          (void);
GListModel         *cinnamon_bg_monitors_get_monitors (CinnamonBgMonitors *self);

G_END_DECLS
