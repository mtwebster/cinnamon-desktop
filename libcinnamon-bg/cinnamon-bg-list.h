#pragma once

#include <gio/gio.h>
#include "cinnamon-bg-enums.h"
#include "cinnamon-bg-item.h"

G_BEGIN_DECLS

#define CINNAMON_TYPE_BG_LIST (cinnamon_bg_list_get_type ())
G_DECLARE_FINAL_TYPE (CinnamonBgList, cinnamon_bg_list, CINNAMON, BG_LIST, GObject)

CinnamonBgList *cinnamon_bg_list_new        (void);
void            cinnamon_bg_list_set_single_uri (CinnamonBgList *self, const char *uri);
void            cinnamon_bg_list_set_single_item (CinnamonBgList *self, CinnamonBgItem *item);
void            cinnamon_bg_list_save_pictures (CinnamonBgList *self);
void            cinnamon_bg_list_add_item   (CinnamonBgList *self, CinnamonBgItem *item);
void            cinnamon_bg_list_remove_item (CinnamonBgList *self, CinnamonBgItem *item);
CinnamonBgItem *cinnamon_bg_list_get_item_for_connector (CinnamonBgList *self, const char *connector);
CinnamonBgItem *cinnamon_bg_list_get_single (CinnamonBgList *self);

/* What each monitor should show: a GListModel of n CinnamonBgItem, one per
   connector. See the docs for the match chain; treat the result as read-only
   (entries alias the stored items). */
GListModel     *cinnamon_bg_list_resolve    (CinnamonBgList     *self,
                                             const char * const *connectors,
                                             const int          *indices,
                                             guint               n);

G_END_DECLS
