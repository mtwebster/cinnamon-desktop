#include "cinnamon-bg-list.h"
#include <gio/gio.h>

/* Uses the installed org.cinnamon.desktop.background schema with an in-memory
   backend (set in main before any GSettings is created). */

static void
test_save_then_load_roundtrip (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  CinnamonBgList *list = cinnamon_bg_list_new ();

  CinnamonBgItem *it = cinnamon_bg_item_new ();
  g_object_set (it, "connector", "DP-1", "picture-uri", "file:///x.jpg",
                "picture-options", CINNAMON_BG_PLACEMENT_ZOOM, NULL);
  g_list_store_append (G_LIST_STORE (cinnamon_bg_list_get_items (list)), it);
  g_object_set (list, "mode", CINNAMON_BG_MODE_INDEPENDENT, NULL);
  cinnamon_bg_list_save (list);

  CinnamonBgList *list2 = cinnamon_bg_list_new ();
  cinnamon_bg_list_load (list2);

  CinnamonBgMode m;
  g_object_get (list2, "mode", &m, NULL);
  g_assert_cmpint (m, ==, CINNAMON_BG_MODE_INDEPENDENT);

  GListModel *items = cinnamon_bg_list_get_items (list2);
  g_assert_cmpuint (g_list_model_get_n_items (items), ==, 1);
  g_autoptr(CinnamonBgItem) got = g_list_model_get_item (items, 0);
  g_assert_cmpstr (cinnamon_bg_item_get_connector (got), ==, "DP-1");
  g_assert_cmpstr (cinnamon_bg_item_get_picture_uri (got), ==, "file:///x.jpg");

  g_object_unref (it);
  g_object_unref (list);
  g_object_unref (list2);
}

static void
test_resolve_inherit (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  CinnamonBgList *list = cinnamon_bg_list_new ();
  GListStore *st = G_LIST_STORE (cinnamon_bg_list_get_items (list));
  g_list_store_remove_all (st);                 /* deterministic regardless of test order */
  g_object_set (list, "mode", CINNAMON_BG_MODE_INDEPENDENT, NULL);

  CinnamonBgItem *a = cinnamon_bg_item_new (); g_object_set (a, "connector", "DP-1", NULL);
  CinnamonBgItem *b = cinnamon_bg_item_new (); g_object_set (b, "connector", "DP-3", NULL);
  g_list_store_append (st, a);
  g_list_store_append (st, b);

  const char *mons[] = { "DP-1", "DP-2", "DP-3" };
  GListModel *r = cinnamon_bg_list_resolve (list, mons, NULL, 3);
  g_autoptr(CinnamonBgItem) r0 = g_list_model_get_item (r, 0);
  g_autoptr(CinnamonBgItem) r1 = g_list_model_get_item (r, 1);
  g_autoptr(CinnamonBgItem) r2 = g_list_model_get_item (r, 2);
  g_assert_cmpstr (cinnamon_bg_item_get_connector (r0), ==, "DP-1");
  g_assert_cmpstr (cinnamon_bg_item_get_connector (r1), ==, "DP-1"); /* inherited */
  g_assert_cmpstr (cinnamon_bg_item_get_connector (r2), ==, "DP-3");
  g_object_unref (r);

  g_object_unref (a);
  g_object_unref (b);
  g_object_unref (list);
}

static void
test_resolve_single_mode (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  CinnamonBgList *list = cinnamon_bg_list_new ();
  g_object_set (list, "mode", CINNAMON_BG_MODE_MIRROR, NULL);

  const char *mons[] = { "DP-1", "DP-2" };
  GListModel *r = cinnamon_bg_list_resolve (list, mons, NULL, 2);
  g_autoptr(CinnamonBgItem) r0 = g_list_model_get_item (r, 0);
  g_autoptr(CinnamonBgItem) r1 = g_list_model_get_item (r, 1);
  g_assert_true (r0 == cinnamon_bg_list_get_single (list));
  g_assert_true (r1 == cinnamon_bg_list_get_single (list));
  g_object_unref (r);

  g_object_unref (list);
}

static void
test_resolve_inherits_slideshow_source (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  CinnamonBgList *list = cinnamon_bg_list_new ();
  GListStore *st = G_LIST_STORE (cinnamon_bg_list_get_items (list));
  g_list_store_remove_all (st);
  g_object_set (list, "mode", CINNAMON_BG_MODE_INDEPENDENT, NULL);

  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a, "connector", "DP-1", "slideshow-source", "directory:///a", NULL);
  g_list_store_append (st, a);

  const char *mons[] = { "DP-1", "DP-2" };
  GListModel *r = cinnamon_bg_list_resolve (list, mons, NULL, 2);
  g_autoptr(CinnamonBgItem) r1 = g_list_model_get_item (r, 1);   /* unconfigured */
  g_assert_cmpstr (cinnamon_bg_item_get_slideshow_source (r1), ==, "directory:///a");
  g_object_unref (r);

  g_object_unref (a);
  g_object_unref (list);
}

static void
test_single_from_list_head (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  CinnamonBgList *list = cinnamon_bg_list_new ();
  GListStore *st = G_LIST_STORE (cinnamon_bg_list_get_items (list));
  g_list_store_remove_all (st);

  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a, "connector", "DP-1", "picture-uri", "file:///head.jpg", NULL);
  g_list_store_append (st, a);
  cinnamon_bg_list_save (list);   /* persist so load() reads it back from gsettings */

  cinnamon_bg_list_load (list);   /* rebuilds single from list[0] */
  CinnamonBgItem *single = cinnamon_bg_list_get_single (list);
  g_assert_cmpstr (cinnamon_bg_item_get_picture_uri (single), ==, "file:///head.jpg");

  g_object_unref (a);
  g_object_unref (list);
}

static void
test_set_single_uri (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  CinnamonBgList *list = cinnamon_bg_list_new ();

  cinnamon_bg_list_set_single_uri (list, "file:///wall.jpg");

  CinnamonBgMode m;
  g_object_get (list, "mode", &m, NULL);
  g_assert_cmpint (m, ==, CINNAMON_BG_MODE_MIRROR);

  GListModel *items = cinnamon_bg_list_get_items (list);
  g_assert_cmpuint (g_list_model_get_n_items (items), ==, 1);
  g_autoptr(CinnamonBgItem) it = g_list_model_get_item (items, 0);
  g_assert_cmpstr (cinnamon_bg_item_get_picture_uri (it), ==, "file:///wall.jpg");
  g_assert_cmpint (cinnamon_bg_item_get_picture_options (it), ==, CINNAMON_BG_PLACEMENT_ZOOM);

  g_object_unref (list);
}

static void
test_set_single_item (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  CinnamonBgList *list = cinnamon_bg_list_new ();
  GListStore *st = G_LIST_STORE (cinnamon_bg_list_get_items (list));
  g_list_store_remove_all (st);
  g_object_set (list, "mode", CINNAMON_BG_MODE_INDEPENDENT, NULL);

  /* Start from a two-monitor independent layout. */
  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a, "connector", "DP-1", "picture-uri", "file:///a.jpg", NULL);
  CinnamonBgItem *b = cinnamon_bg_item_new ();
  g_object_set (b, "connector", "DP-2", "picture-uri", "file:///b.jpg", NULL);
  g_list_store_append (st, a);
  g_list_store_append (st, b);
  cinnamon_bg_list_save (list);

  /* Replace it all with one centered picture. */
  g_autoptr(CinnamonBgItem) item = cinnamon_bg_item_new ();
  g_object_set (item,
                "picture-uri", "file:///wall.jpg",
                "picture-options", CINNAMON_BG_PLACEMENT_CENTERED,
                NULL);
  cinnamon_bg_list_set_single_item (list, item);

  /* Mode reset to mirror and persisted; the item's properties survive. */
  g_autofree char *mode = g_settings_get_string (s, "background-mode");
  g_assert_cmpstr (mode, ==, "mirror");

  CinnamonBgList *reload = cinnamon_bg_list_new ();
  GListModel *items = cinnamon_bg_list_get_items (reload);
  g_assert_cmpuint (g_list_model_get_n_items (items), ==, 1);
  g_autoptr(CinnamonBgItem) got = g_list_model_get_item (items, 0);
  g_assert_cmpstr (cinnamon_bg_item_get_picture_uri (got), ==, "file:///wall.jpg");
  g_assert_cmpint (cinnamon_bg_item_get_picture_options (got), ==, CINNAMON_BG_PLACEMENT_CENTERED);

  g_object_unref (a);
  g_object_unref (b);
  g_object_unref (list);
  g_object_unref (reload);
}

static void
test_resolve_by_index (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  CinnamonBgList *list = cinnamon_bg_list_new ();
  GListStore *st = G_LIST_STORE (cinnamon_bg_list_get_items (list));
  g_list_store_remove_all (st);
  g_object_set (list, "mode", CINNAMON_BG_MODE_INDEPENDENT, NULL);

  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a, "connector", "DP-1", "index", 0, "picture-uri", "file:///a.jpg", NULL);
  g_list_store_append (st, a);

  /* A different session renamed the connector, but the logical index is stable,
     so we still resolve to the stored entry via the index fallback. */
  const char *mons[] = { "DP-9" };
  const int idx[] = { 0 };
  GListModel *r = cinnamon_bg_list_resolve (list, mons, idx, 1);
  g_autoptr(CinnamonBgItem) r0 = g_list_model_get_item (r, 0);
  g_assert_cmpstr (cinnamon_bg_item_get_picture_uri (r0), ==, "file:///a.jpg");
  g_assert_cmpstr (cinnamon_bg_item_get_connector (r0), ==, "DP-1");
  g_object_unref (r);

  g_object_unref (a);
  g_object_unref (list);
}

static void
test_update_one_entry (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  CinnamonBgList *list = cinnamon_bg_list_new ();
  GListStore *st = G_LIST_STORE (cinnamon_bg_list_get_items (list));
  g_list_store_remove_all (st);
  g_object_set (list, "mode", CINNAMON_BG_MODE_INDEPENDENT, NULL);

  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a, "connector", "DP-1", "picture-uri", "file:///a.jpg", NULL);
  CinnamonBgItem *b = cinnamon_bg_item_new ();
  g_object_set (b, "connector", "DP-2", "picture-uri", "file:///b.jpg", NULL);
  g_list_store_append (st, a);
  g_list_store_append (st, b);
  cinnamon_bg_list_save (list);

  /* The slideshow's per-tick write: mutate one entry, save_pictures. */
  g_object_set (b, "picture-uri", "file:///b2.jpg", NULL);
  cinnamon_bg_list_save_pictures (list);

  /* background-mode untouched, only DP-2's uri changed, DP-1 preserved. */
  g_autofree char *mode = g_settings_get_string (s, "background-mode");
  g_assert_cmpstr (mode, ==, "independent");
  CinnamonBgList *reloaded = cinnamon_bg_list_new ();
  GListModel *items = cinnamon_bg_list_get_items (reloaded);
  g_assert_cmpuint (g_list_model_get_n_items (items), ==, 2);
  g_autoptr(CinnamonBgItem) r0 = g_list_model_get_item (items, 0);
  g_autoptr(CinnamonBgItem) r1 = g_list_model_get_item (items, 1);
  g_assert_cmpstr (cinnamon_bg_item_get_picture_uri (r0), ==, "file:///a.jpg");
  g_assert_cmpstr (cinnamon_bg_item_get_picture_uri (r1), ==, "file:///b2.jpg");

  g_object_unref (a);
  g_object_unref (b);
  g_object_unref (list);
  g_object_unref (reloaded);
}

static guint changed_count;
static void on_list_changed (CinnamonBgList *l, gpointer d) { changed_count++; }

static void
test_changed_ignores_unrelated_keys (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  /* Known baseline (the memory backend is shared across tests). */
  g_settings_set_string (s, "background-mode", "mirror");
  while (g_main_context_iteration (NULL, FALSE));

  CinnamonBgList *list = cinnamon_bg_list_new ();
  g_signal_connect (list, "changed", G_CALLBACK (on_list_changed), NULL);

  changed_count = 0;
  g_settings_set_int (s, "picture-opacity", 55);   /* unrelated key */
  while (g_main_context_iteration (NULL, FALSE));
  g_assert_cmpuint (changed_count, ==, 0);

  g_settings_set_string (s, "background-mode", "independent");   /* owned key, real change */
  while (g_main_context_iteration (NULL, FALSE));
  g_assert_cmpuint (changed_count, ==, 1);

  g_object_unref (list);
}

static void
test_single_is_list_head_identity (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  CinnamonBgList *list = cinnamon_bg_list_new ();
  GListStore *st = G_LIST_STORE (cinnamon_bg_list_get_items (list));
  g_list_store_remove_all (st);

  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a, "connector", "DP-1", "picture-uri", "file:///a.jpg", NULL);
  g_list_store_append (st, a);

  g_autoptr(CinnamonBgItem) head = g_list_model_get_item (cinnamon_bg_list_get_items (list), 0);
  g_assert_true (cinnamon_bg_list_get_single (list) == head);   /* same instance */

  g_object_unref (a);
  g_object_unref (list);
}

static void
test_save_pictures_omits_mode (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  g_settings_set_string (s, "background-mode", "independent");
  while (g_main_context_iteration (NULL, FALSE));

  CinnamonBgList *list = cinnamon_bg_list_new ();
  GListStore *items = G_LIST_STORE (cinnamon_bg_list_get_items (list));
  g_list_store_remove_all (items);
  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a, "connector", "DP-1", "picture-uri", "file:///a.jpg", NULL);
  g_list_store_append (items, a);

  /* Flip the in-memory mode enum; save_pictures must NOT persist it. */
  g_object_set (list, "mode", CINNAMON_BG_MODE_MIRROR, NULL);
  cinnamon_bg_list_save_pictures (list);

  g_autofree char *mode = g_settings_get_string (s, "background-mode");
  g_assert_cmpstr (mode, ==, "independent");   /* unchanged by save_pictures */

  /* picture-uri-list WAS written: a fresh list reads the entry back. */
  CinnamonBgList *reload = cinnamon_bg_list_new ();
  GListModel *ri = cinnamon_bg_list_get_items (reload);
  g_assert_cmpuint (g_list_model_get_n_items (ri), ==, 1);
  g_autoptr(CinnamonBgItem) got = g_list_model_get_item (ri, 0);
  g_assert_cmpstr (cinnamon_bg_item_get_picture_uri (got), ==, "file:///a.jpg");

  g_object_unref (a);
  g_object_unref (list);
  g_object_unref (reload);
}

int
main (int argc, char **argv)
{
  g_setenv ("GSETTINGS_BACKEND", "memory", TRUE);
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/list/save-load", test_save_then_load_roundtrip);
  g_test_add_func ("/list/update-one-entry", test_update_one_entry);
  g_test_add_func ("/list/changed-narrow", test_changed_ignores_unrelated_keys);
  g_test_add_func ("/list/single-is-head", test_single_is_list_head_identity);
  g_test_add_func ("/list/resolve-inherit", test_resolve_inherit);
  g_test_add_func ("/list/resolve-single", test_resolve_single_mode);
  g_test_add_func ("/list/resolve-slideshow-source", test_resolve_inherits_slideshow_source);
  g_test_add_func ("/list/single-from-head", test_single_from_list_head);
  g_test_add_func ("/list/set-single-uri", test_set_single_uri);
  g_test_add_func ("/list/set-single-item", test_set_single_item);
  g_test_add_func ("/list/resolve-by-index", test_resolve_by_index);
  g_test_add_func ("/list/save-pictures-omits-mode", test_save_pictures_omits_mode);
  return g_test_run ();
}
