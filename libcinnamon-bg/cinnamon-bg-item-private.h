#pragma once

#include "cinnamon-bg-item.h"

G_BEGIN_DECLS

/* The picture-uri-list storage format, private to CinnamonBgList and the
 * tests so the serialized a{sv} layout stays an implementation detail. */
CinnamonBgItem     *cinnamon_bg_item_new_from_variant (GVariant *entry);
GVariant           *cinnamon_bg_item_to_variant       (CinnamonBgItem *self);

G_END_DECLS
