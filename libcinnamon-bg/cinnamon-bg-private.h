#pragma once

#include "cinnamon-bg-item.h"
#include "cinnamon-bg-list.h"

G_BEGIN_DECLS

/* The picture-uri-list storage format, private to CinnamonBgList and the
 * tests so the serialized a{sv} layout stays an implementation detail. */
CinnamonBgItem     *cinnamon_bg_item_new_from_variant (GVariant *entry);
GVariant           *cinnamon_bg_item_to_variant       (CinnamonBgItem *self);

/* Consumers write the index property; only the resolver reads it back. */
int                 cinnamon_bg_item_get_index        (CinnamonBgItem *self);

/* Load/save of the whole configuration. Private: the list loads itself and
 * reloads on key changes, set_single_item() is the only mode writer, and
 * everything else must go through cinnamon_bg_list_save_pictures() so it
 * cannot clobber a mode it does not own. */
void                cinnamon_bg_list_load             (CinnamonBgList *self);
void                cinnamon_bg_list_save             (CinnamonBgList *self);

/* The match chain itself, against any monitor model. cinnamon_bg_list_resolve()
 * is this against the real layout; private so the tests can resolve against a
 * hand-built model without a window manager on the bus. */
GListModel         *cinnamon_bg_list_resolve_for_monitors (CinnamonBgList *self,
                                                           GListModel     *monitors);

G_END_DECLS
