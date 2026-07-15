#pragma once

#include <gio/gio.h>

G_BEGIN_DECLS

#define CINNAMON_TYPE_BG_MONITOR_INFO (cinnamon_bg_monitor_info_get_type ())
G_DECLARE_FINAL_TYPE (CinnamonBgMonitorInfo, cinnamon_bg_monitor_info, CINNAMON, BG_MONITOR_INFO, GObject)

G_END_DECLS
