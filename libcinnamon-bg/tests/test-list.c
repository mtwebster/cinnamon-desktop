#include "cinnamon-bg-private.h"
#include <gio/gio.h>

/* Uses the installed org.cinnamon.desktop.background schema with an in-memory
   backend (set in main before any GSettings is created). */

/* Mode is read-only on the list, so tests change it the way consumers do:
   write the background-mode key, then iterate the main context so every live
   list reloads (which also rebuilds its items — set the mode before them). */

/* Monitors as resolve() sees them: a plain model of CinnamonBgMonitorInfo, so
   the match chain is testable without a window manager on the bus. Pass -1 for
   an index that should not match. */
static GListModel *
monitors (const char * const *connectors, const int *indices, guint n)
{
  GListStore *store = g_list_store_new (CINNAMON_TYPE_BG_MONITOR_INFO);

  for (guint i = 0; i < n; i++) {
      g_autoptr(CinnamonBgMonitorInfo) info =
        g_object_new (CINNAMON_TYPE_BG_MONITOR_INFO,
                      "connector", connectors[i],
                      "index", indices ? indices[i] : -1,
                      NULL);
      g_list_store_append (store, info);
  }

  return G_LIST_MODEL (store);
}

static void
set_mode (GSettings *s, const char *nick)
{
  g_settings_set_string (s, "background-mode", nick);
  while (g_main_context_iteration (NULL, FALSE));
}

/* Deterministic empty starting point regardless of test order: the schema
   default for picture-uri-list is [], and live lists reload to empty. */
static void
clear_pictures (GSettings *s)
{
  g_settings_reset (s, "picture-uri-list");
  while (g_main_context_iteration (NULL, FALSE));
}

static void
test_save_then_load_roundtrip (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  set_mode (s, "independent");
  clear_pictures (s);
  CinnamonBgList *list = cinnamon_bg_list_new ();

  CinnamonBgItem *it = cinnamon_bg_item_new ();
  g_object_set (it, "connector", "DP-1", "picture-uri", "file:///x.jpg",
                "picture-options", CINNAMON_BG_PLACEMENT_ZOOM, NULL);
  cinnamon_bg_list_add_item (list, it);
  cinnamon_bg_list_save (list);

  CinnamonBgList *list2 = cinnamon_bg_list_new ();
  cinnamon_bg_list_load (list2);

  CinnamonBgMode m;
  g_object_get (list2, "mode", &m, NULL);
  g_assert_cmpint (m, ==, CINNAMON_BG_MODE_INDEPENDENT);

  g_assert_cmpuint (g_list_model_get_n_items (G_LIST_MODEL (list2)), ==, 1);
  g_autoptr(CinnamonBgItem) got = g_list_model_get_item (G_LIST_MODEL (list2), 0);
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
  set_mode (s, "independent");
  clear_pictures (s);
  CinnamonBgList *list = cinnamon_bg_list_new ();

  CinnamonBgItem *a = cinnamon_bg_item_new (); g_object_set (a, "connector", "DP-1", NULL);
  CinnamonBgItem *b = cinnamon_bg_item_new (); g_object_set (b, "connector", "DP-3", NULL);
  cinnamon_bg_list_add_item (list, a);
  cinnamon_bg_list_add_item (list, b);

  const char *mons[] = { "DP-1", "DP-2", "DP-3" };
  g_autoptr(GListModel) mm = monitors (mons, NULL, 3);
  GListModel *r = cinnamon_bg_list_resolve_for_monitors (list, mm);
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
  set_mode (s, "mirror");
  CinnamonBgList *list = cinnamon_bg_list_new ();

  const char *mons[] = { "DP-1", "DP-2" };
  g_autoptr(GListModel) mm = monitors (mons, NULL, 2);
  GListModel *r = cinnamon_bg_list_resolve_for_monitors (list, mm);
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
  set_mode (s, "independent");
  clear_pictures (s);
  CinnamonBgList *list = cinnamon_bg_list_new ();

  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a, "connector", "DP-1", "slideshow-source", "directory:///a", NULL);
  cinnamon_bg_list_add_item (list, a);

  const char *mons[] = { "DP-1", "DP-2" };
  g_autoptr(GListModel) mm = monitors (mons, NULL, 2);
  GListModel *r = cinnamon_bg_list_resolve_for_monitors (list, mm);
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
  clear_pictures (s);
  CinnamonBgList *list = cinnamon_bg_list_new ();

  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a, "connector", "DP-1", "picture-uri", "file:///head.jpg", NULL);
  cinnamon_bg_list_add_item (list, a);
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

  g_assert_cmpuint (g_list_model_get_n_items (G_LIST_MODEL (list)), ==, 1);
  g_autoptr(CinnamonBgItem) it = g_list_model_get_item (G_LIST_MODEL (list), 0);
  g_assert_cmpstr (cinnamon_bg_item_get_picture_uri (it), ==, "file:///wall.jpg");
  g_assert_cmpint (cinnamon_bg_item_get_picture_options (it), ==, CINNAMON_BG_PLACEMENT_ZOOM);

  g_object_unref (list);
}

static void
test_set_single_item (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  set_mode (s, "independent");
  clear_pictures (s);
  CinnamonBgList *list = cinnamon_bg_list_new ();

  /* Start from a two-monitor independent layout. */
  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a, "connector", "DP-1", "picture-uri", "file:///a.jpg", NULL);
  CinnamonBgItem *b = cinnamon_bg_item_new ();
  g_object_set (b, "connector", "DP-2", "picture-uri", "file:///b.jpg", NULL);
  cinnamon_bg_list_add_item (list, a);
  cinnamon_bg_list_add_item (list, b);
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
  g_assert_cmpuint (g_list_model_get_n_items (G_LIST_MODEL (reload)), ==, 1);
  g_autoptr(CinnamonBgItem) got = g_list_model_get_item (G_LIST_MODEL (reload), 0);
  g_assert_cmpstr (cinnamon_bg_item_get_picture_uri (got), ==, "file:///wall.jpg");
  g_assert_cmpint (cinnamon_bg_item_get_picture_options (got), ==, CINNAMON_BG_PLACEMENT_CENTERED);

  g_object_unref (a);
  g_object_unref (b);
  g_object_unref (list);
  g_object_unref (reload);
}

static void
test_set_single_item_borrowed (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  clear_pictures (s);
  CinnamonBgList *list = cinnamon_bg_list_new ();

  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a, "connector", "DP-1", "picture-uri", "file:///a.jpg", NULL);
  cinnamon_bg_list_add_item (list, a);
  g_object_unref (a);   /* the store now holds the only reference */

  /* "Keep just this one": pass the borrowed entry straight back in;
     set_single_item must keep it alive across its own remove_all. */
  CinnamonBgItem *borrowed = cinnamon_bg_list_get_item_for_connector (list, "DP-1");
  cinnamon_bg_list_set_single_item (list, borrowed);

  g_assert_cmpuint (g_list_model_get_n_items (G_LIST_MODEL (list)), ==, 1);
  g_autoptr(CinnamonBgItem) got = g_list_model_get_item (G_LIST_MODEL (list), 0);
  g_assert_true (got == borrowed);
  g_assert_cmpstr (cinnamon_bg_item_get_picture_uri (got), ==, "file:///a.jpg");

  g_object_unref (list);
}

static void
test_resolve_by_index (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  set_mode (s, "independent");
  clear_pictures (s);
  CinnamonBgList *list = cinnamon_bg_list_new ();

  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a, "connector", "DP-1", "index", 0, "picture-uri", "file:///a.jpg", NULL);
  cinnamon_bg_list_add_item (list, a);

  /* A different session renamed the connector, but the logical index is stable,
     so we still resolve to the stored entry via the index fallback. */
  const char *mons[] = { "DP-9" };
  const int idx[] = { 0 };
  g_autoptr(GListModel) mm = monitors (mons, idx, 1);
  GListModel *r = cinnamon_bg_list_resolve_for_monitors (list, mm);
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
  set_mode (s, "independent");
  clear_pictures (s);
  CinnamonBgList *list = cinnamon_bg_list_new ();

  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a, "connector", "DP-1", "picture-uri", "file:///a.jpg", NULL);
  CinnamonBgItem *b = cinnamon_bg_item_new ();
  g_object_set (b, "connector", "DP-2", "picture-uri", "file:///b.jpg", NULL);
  cinnamon_bg_list_add_item (list, a);
  cinnamon_bg_list_add_item (list, b);
  cinnamon_bg_list_save (list);

  /* The slideshow's per-tick write: mutate one entry, save_pictures. */
  g_object_set (b, "picture-uri", "file:///b2.jpg", NULL);
  cinnamon_bg_list_save_pictures (list);

  /* background-mode untouched, only DP-2's uri changed, DP-1 preserved. */
  g_autofree char *mode = g_settings_get_string (s, "background-mode");
  g_assert_cmpstr (mode, ==, "independent");
  CinnamonBgList *reloaded = cinnamon_bg_list_new ();
  g_assert_cmpuint (g_list_model_get_n_items (G_LIST_MODEL (reloaded)), ==, 2);
  g_autoptr(CinnamonBgItem) r0 = g_list_model_get_item (G_LIST_MODEL (reloaded), 0);
  g_autoptr(CinnamonBgItem) r1 = g_list_model_get_item (G_LIST_MODEL (reloaded), 1);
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
  clear_pictures (s);
  CinnamonBgList *list = cinnamon_bg_list_new ();

  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a, "connector", "DP-1", "picture-uri", "file:///a.jpg", NULL);
  cinnamon_bg_list_add_item (list, a);

  g_autoptr(CinnamonBgItem) head = g_list_model_get_item (G_LIST_MODEL (list), 0);
  g_assert_true (cinnamon_bg_list_get_single (list) == head);   /* same instance */

  g_object_unref (a);
  g_object_unref (list);
}

static guint mode_key_writes;
static void on_mode_key_written (GSettings *s, const char *key, gpointer d) { mode_key_writes++; }

static void
test_save_pictures_omits_mode (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  set_mode (s, "independent");
  clear_pictures (s);

  CinnamonBgList *list = cinnamon_bg_list_new ();
  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a, "connector", "DP-1", "picture-uri", "file:///a.jpg", NULL);
  cinnamon_bg_list_add_item (list, a);

  /* A write emits changed on other GSettings objects even for an unchanged
     value, so a zero count proves save_pictures never touches the key. */
  gulong id = g_signal_connect (s, "changed::background-mode",
                                G_CALLBACK (on_mode_key_written), NULL);
  mode_key_writes = 0;
  cinnamon_bg_list_save_pictures (list);
  while (g_main_context_iteration (NULL, FALSE));
  g_assert_cmpuint (mode_key_writes, ==, 0);
  g_signal_handler_disconnect (s, id);

  g_autofree char *mode = g_settings_get_string (s, "background-mode");
  g_assert_cmpstr (mode, ==, "independent");   /* untouched by save_pictures */

  /* picture-uri-list WAS written: a fresh list reads the entry back. */
  CinnamonBgList *reload = cinnamon_bg_list_new ();
  g_assert_cmpuint (g_list_model_get_n_items (G_LIST_MODEL (reload)), ==, 1);
  g_autoptr(CinnamonBgItem) got = g_list_model_get_item (G_LIST_MODEL (reload), 0);
  g_assert_cmpstr (cinnamon_bg_item_get_picture_uri (got), ==, "file:///a.jpg");

  g_object_unref (a);
  g_object_unref (list);
  g_object_unref (reload);
}

static guint model_changes;
static void on_model_items_changed (GListModel *m, guint p, guint r, guint a, gpointer d) { model_changes++; }

static void
test_model_and_upsert (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  clear_pictures (s);
  CinnamonBgList *list = cinnamon_bg_list_new ();

  g_assert_true (G_IS_LIST_MODEL (list));
  g_assert_true (g_list_model_get_item_type (G_LIST_MODEL (list)) == CINNAMON_TYPE_BG_ITEM);
  g_signal_connect (list, "items-changed", G_CALLBACK (on_model_items_changed), NULL);

  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a, "connector", "DP-1", "picture-uri", "file:///a.jpg", NULL);
  CinnamonBgItem *b = cinnamon_bg_item_new ();
  g_object_set (b, "connector", "DP-2", "picture-uri", "file:///b.jpg", NULL);

  model_changes = 0;
  cinnamon_bg_list_add_item (list, a);
  cinnamon_bg_list_add_item (list, b);
  g_assert_cmpuint (model_changes, ==, 2);   /* items-changed forwarded from the store */
  g_assert_cmpuint (g_list_model_get_n_items (G_LIST_MODEL (list)), ==, 2);

  /* Same connector upserts in place: no duplicate, position preserved. */
  CinnamonBgItem *a2 = cinnamon_bg_item_new ();
  g_object_set (a2, "connector", "DP-1", "picture-uri", "file:///a2.jpg", NULL);
  cinnamon_bg_list_add_item (list, a2);
  g_assert_cmpuint (g_list_model_get_n_items (G_LIST_MODEL (list)), ==, 2);
  g_autoptr(CinnamonBgItem) head = g_list_model_get_item (G_LIST_MODEL (list), 0);
  g_assert_true (head == a2);

  /* Re-adding a stored item is a no-op. */
  model_changes = 0;
  cinnamon_bg_list_add_item (list, a2);
  g_assert_cmpuint (model_changes, ==, 0);
  g_assert_cmpuint (g_list_model_get_n_items (G_LIST_MODEL (list)), ==, 2);

  /* The lookup finds live entries by connector, and misses honestly. */
  g_assert_true (cinnamon_bg_list_get_item_for_connector (list, "DP-1") == a2);
  g_assert_true (cinnamon_bg_list_get_item_for_connector (list, "DP-2") == b);
  g_assert_null (cinnamon_bg_list_get_item_for_connector (list, "DP-9"));

  /* remove_item drops a stored entry (with a signal), tolerates a stranger. */
  model_changes = 0;
  cinnamon_bg_list_remove_item (list, a2);
  g_assert_cmpuint (model_changes, ==, 1);
  g_assert_cmpuint (g_list_model_get_n_items (G_LIST_MODEL (list)), ==, 1);
  g_assert_null (cinnamon_bg_list_get_item_for_connector (list, "DP-1"));
  cinnamon_bg_list_remove_item (list, a);   /* never stored (upserted away): no-op */
  g_assert_cmpuint (g_list_model_get_n_items (G_LIST_MODEL (list)), ==, 1);

  g_object_unref (a);
  g_object_unref (a2);
  g_object_unref (b);
  g_object_unref (list);
}

/* An empty connector must not match the representative entry by name -- that
   entry carries an empty connector itself, so it would match every unnamed
   monitor and defeat the index/inherit chain. */
static void
test_resolve_ignores_empty_connector (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  set_mode (s, "independent");
  clear_pictures (s);
  CinnamonBgList *list = cinnamon_bg_list_new ();

  /* The representative entry, which carries no connector of its own. */
  CinnamonBgItem *rep = cinnamon_bg_item_new ();
  g_object_set (rep, "picture-uri", "file:///rep.jpg", NULL);
  cinnamon_bg_list_add_item (list, rep);

  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a, "connector", "DP-1", "picture-uri", "file:///a.jpg", NULL);
  cinnamon_bg_list_add_item (list, a);

  const char *mons[] = { "DP-1", "" };
  g_autoptr(GListModel) mm = monitors (mons, NULL, 2);
  GListModel *r = cinnamon_bg_list_resolve_for_monitors (list, mm);
  g_autoptr(CinnamonBgItem) r1 = g_list_model_get_item (r, 1);

  /* Inherits its neighbour. Matching "" by name would have found @rep. */
  g_assert_cmpstr (cinnamon_bg_item_get_picture_uri (r1), ==, "file:///a.jpg");
  g_object_unref (r);

  g_object_unref (rep);
  g_object_unref (a);
  g_object_unref (list);
}

/* One entry per monitor, in the monitors' order, so callers can walk the two
   models together. */
static void
test_resolve_is_one_per_monitor (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  set_mode (s, "independent");
  clear_pictures (s);
  CinnamonBgList *list = cinnamon_bg_list_new ();

  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a, "connector", "DP-2", "picture-uri", "file:///b.jpg", NULL);
  cinnamon_bg_list_add_item (list, a);

  const char *mons[] = { "DP-1", "DP-2", "DP-3", "DP-4" };
  g_autoptr(GListModel) mm = monitors (mons, NULL, 4);
  GListModel *r = cinnamon_bg_list_resolve_for_monitors (list, mm);

  g_assert_cmpuint (g_list_model_get_n_items (r), ==, 4);
  g_autoptr(CinnamonBgItem) r1 = g_list_model_get_item (r, 1);
  g_assert_cmpstr (cinnamon_bg_item_get_connector (r1), ==, "DP-2");
  g_object_unref (r);

  g_object_unref (a);
  g_object_unref (list);
}


/* The representative is found by having no connector, not by being first.
   Insertion order is invisible to anyone reading the stored list, so mirror
   and spanned must not depend on it. */
static void
test_single_is_the_connectorless_entry (void)
{
  g_autoptr(GSettings) s = g_settings_new ("org.cinnamon.desktop.background");
  set_mode (s, "mirror");
  clear_pictures (s);
  CinnamonBgList *list = cinnamon_bg_list_new ();

  CinnamonBgItem *per_monitor = cinnamon_bg_item_new ();
  g_object_set (per_monitor, "connector", "DP-1", "picture-uri", "file:///dp1.jpg", NULL);
  cinnamon_bg_list_add_item (list, per_monitor);

  CinnamonBgItem *rep = cinnamon_bg_item_new ();
  g_object_set (rep, "picture-uri", "file:///rep.jpg", NULL);
  cinnamon_bg_list_add_item (list, rep);      /* second, not first */

  g_assert_cmpstr (cinnamon_bg_item_get_picture_uri (cinnamon_bg_list_get_single (list)),
                   ==, "file:///rep.jpg");

  g_object_unref (per_monitor);
  g_object_unref (rep);
  g_object_unref (list);
}


int
main (int argc, char **argv)
{
  g_setenv ("GSETTINGS_BACKEND", "memory", TRUE);
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/list/save-load", test_save_then_load_roundtrip);
  g_test_add_func ("/list/update-one-entry", test_update_one_entry);
  g_test_add_func ("/list/changed-narrow", test_changed_ignores_unrelated_keys);
  g_test_add_func ("/list/single-is-connectorless", test_single_is_the_connectorless_entry);
  g_test_add_func ("/list/single-is-head", test_single_is_list_head_identity);
  g_test_add_func ("/list/model-and-upsert", test_model_and_upsert);
  g_test_add_func ("/list/resolve-inherit", test_resolve_inherit);
  g_test_add_func ("/list/resolve-empty-connector", test_resolve_ignores_empty_connector);
  g_test_add_func ("/list/resolve-one-per-monitor", test_resolve_is_one_per_monitor);
  g_test_add_func ("/list/resolve-single", test_resolve_single_mode);
  g_test_add_func ("/list/resolve-slideshow-source", test_resolve_inherits_slideshow_source);
  g_test_add_func ("/list/single-from-head", test_single_from_list_head);
  g_test_add_func ("/list/set-single-uri", test_set_single_uri);
  g_test_add_func ("/list/set-single-item", test_set_single_item);
  g_test_add_func ("/list/set-single-item-borrowed", test_set_single_item_borrowed);
  g_test_add_func ("/list/resolve-by-index", test_resolve_by_index);
  g_test_add_func ("/list/save-pictures-omits-mode", test_save_pictures_omits_mode);
  return g_test_run ();
}
