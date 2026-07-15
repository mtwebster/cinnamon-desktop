#pragma once

#include <glib-object.h>
#include "cinnamon-bg-enums.h"

G_BEGIN_DECLS

#define CINNAMON_TYPE_BG_ITEM (cinnamon_bg_item_get_type ())
G_DECLARE_FINAL_TYPE (CinnamonBgItem, cinnamon_bg_item, CINNAMON, BG_ITEM, GObject)

CinnamonBgItem     *cinnamon_bg_item_new              (void);
gboolean            cinnamon_bg_item_has_picture      (CinnamonBgItem *self);

const char         *cinnamon_bg_item_get_connector       (CinnamonBgItem *self);
const char         *cinnamon_bg_item_get_picture_uri     (CinnamonBgItem *self);
CinnamonBgPlacement cinnamon_bg_item_get_picture_options (CinnamonBgItem *self);
CinnamonBgShading   cinnamon_bg_item_get_color_shading_type (CinnamonBgItem *self);
const char         *cinnamon_bg_item_get_primary_color   (CinnamonBgItem *self);
const char         *cinnamon_bg_item_get_secondary_color (CinnamonBgItem *self);
const char         *cinnamon_bg_item_get_slideshow_source (CinnamonBgItem *self);
gboolean            cinnamon_bg_item_get_slideshow      (CinnamonBgItem *self);
int                 cinnamon_bg_item_get_index          (CinnamonBgItem *self);

G_END_DECLS
