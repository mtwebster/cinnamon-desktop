#include "cinnamon-bg-list.h"
#include "cinnamon-bg-item-private.h"
#include "cinnamon-bg-enum-types.h"

/**
 * SECTION:cinnamon-bg-list
 * @title: CinnamonBgList
 * @short_description: The stored background configuration
 * @see_also: #CinnamonBgItem, #CinnamonBgMonitors
 *
 * A #CinnamonBgList is the whole desktop background configuration: the
 * `picture-uri-list` and `background-mode` keys of a
 * `org.cinnamon.desktop.background` #GSettings, loaded into a list of
 * #CinnamonBgItem entries.
 *
 * It reloads itself when either of those keys changes underneath it and emits
 * #CinnamonBgList::changed, so consumers can simply connect and repaint. Its
 * own writes do not re-emit, so a component that saves does not process its
 * own change.
 *
 * ## Reading
 *
 * Do not walk cinnamon_bg_list_get_items() to decide what a monitor should
 * show. Call cinnamon_bg_list_resolve() with every connected monitor and index
 * into the result: it applies the connector/index/inherit match chain and
 * honours #CinnamonBgList:mode for you, which is what the renderer paints.
 *
 * ## Writing
 *
 * There are two write paths, and which one is correct depends on what you
 * own:
 *
 * - cinnamon_bg_list_save_pictures() writes `picture-uri-list` only. This is
 *   what a component that does not own the mode (such as the slideshow daemon)
 *   should use.
 * - cinnamon_bg_list_save() writes `background-mode` as well, and so belongs to
 *   whoever owns the mode — the settings panel.
 *
 * Entries for monitors that are not currently connected are not special: they
 * are simply skipped while resolving and picked up again when that monitor
 * returns. Nothing prunes them, so a per-monitor layout survives a monitor
 * being unplugged.
 */

struct _CinnamonBgList {
    GObject parent_instance;
    GSettings *settings;
    CinnamonBgMode mode;
    CinnamonBgItem *single;     /* cache of the representative item: == list[0] when
                                   non-empty, else the flat-key/default */
    GListStore *items;          /* CinnamonBgItem, one per configured monitor */
    gulong changed_id;          /* changed::picture-uri-list */
    gulong changed_mode_id;     /* changed::background-mode */
};

G_DEFINE_FINAL_TYPE (CinnamonBgList, cinnamon_bg_list, G_TYPE_OBJECT)

enum {
    PROP_0,
    PROP_MODE,
    N_PROPS
};
static GParamSpec *props[N_PROPS];

enum {
    SIG_CHANGED,
    N_SIGS
};
static guint sigs[N_SIGS];

static CinnamonBgItem *find_item (GListModel *items, const char *connector);

static CinnamonBgMode
mode_from_nick (const char *nick)
{
    if (g_strcmp0 (nick, "independent") == 0)
        return CINNAMON_BG_MODE_INDEPENDENT;
    if (g_strcmp0 (nick, "spanned") == 0)
        return CINNAMON_BG_MODE_SPANNED;

    return CINNAMON_BG_MODE_MIRROR;
}

static const char *
mode_to_nick (CinnamonBgMode mode)
{
    switch (mode) {
    case CINNAMON_BG_MODE_INDEPENDENT:
        return "independent";
    case CINNAMON_BG_MODE_SPANNED:
        return "spanned";
    default:
        return "mirror";
    }
}

static void
load_single (CinnamonBgList *self)
{
    GListModel *items = G_LIST_MODEL (self->items);

    if (g_list_model_get_n_items (items) > 0) {
        CinnamonBgItem *first = g_list_model_get_item (items, 0);   /* owned */
        g_set_object (&self->single, first);
        g_object_unref (first);
        return;
    }

    /* Migration only: an empty list means a pre-list config, so seed the single
       item from the legacy flat keys. Retires itself on the first save. */
    GVariantBuilder b;

    g_variant_builder_init (&b, G_VARIANT_TYPE ("a{sv}"));

    g_autofree char *uri = g_settings_get_string (self->settings, "picture-uri");
    g_autofree char *pc = g_settings_get_string (self->settings, "primary-color");
    g_autofree char *sc = g_settings_get_string (self->settings, "secondary-color");
    g_autoptr(GVariant) po = g_settings_get_value (self->settings, "picture-options");
    g_autoptr(GVariant) cs = g_settings_get_value (self->settings, "color-shading-type");

    g_variant_builder_add (&b, "{sv}", "picture-uri", g_variant_new_string (uri));
    g_variant_builder_add (&b, "{sv}", "picture-options", po);
    g_variant_builder_add (&b, "{sv}", "color-shading-type", cs);
    g_variant_builder_add (&b, "{sv}", "primary-color", g_variant_new_string (pc));
    g_variant_builder_add (&b, "{sv}", "secondary-color", g_variant_new_string (sc));

    /* Spanning used to be a placement, and is a mode now, so this is the one
       spot where an old 'spanned' desktop can arrive. Carry it over to the mode
       (the entry itself falls back to zoom, which is what spanned always was
       once each monitor's slice of the union is accounted for). */
    if (g_strcmp0 (g_variant_get_string (po, NULL), "spanned") == 0)
        self->mode = CINNAMON_BG_MODE_SPANNED;

    g_autoptr(GVariant) v = g_variant_ref_sink (g_variant_builder_end (&b));
    g_set_object (&self->single, cinnamon_bg_item_new_from_variant (v));
}

/**
 * cinnamon_bg_list_load:
 * @self: a #CinnamonBgList
 *
 * Reloads the configuration from GSettings, discarding any unsaved changes.
 *
 * Called for you by cinnamon_bg_list_new() and whenever the watched keys
 * change, so you rarely need it directly. Emits #CinnamonBgList::changed.
 *
 * Existing #CinnamonBgItem objects are replaced, so any pointers into the list
 * become stale.
 */
void
cinnamon_bg_list_load (CinnamonBgList *self)
{
    g_autofree char *m = g_settings_get_string (self->settings, "background-mode");
    self->mode = mode_from_nick (m);

    g_list_store_remove_all (self->items);

    g_autoptr(GVariant) list = g_settings_get_value (self->settings, "picture-uri-list");
    GVariantIter it;
    GVariant *child;

    g_variant_iter_init (&it, list);
    while ((child = g_variant_iter_next_value (&it))) {
        g_autoptr(CinnamonBgItem) item = cinnamon_bg_item_new_from_variant (child);
        g_list_store_append (self->items, item);
        g_variant_unref (child);
    }

    /* Build the single item from list[0] (empty list -> flat-key migration). */
    load_single (self);

    g_object_notify_by_pspec (G_OBJECT (self), props[PROP_MODE]);
    g_signal_emit (self, sigs[SIG_CHANGED], 0);
}

/**
 * cinnamon_bg_list_save:
 * @self: a #CinnamonBgList
 *
 * Writes both `background-mode` (from #CinnamonBgList:mode) and
 * `picture-uri-list`.
 *
 * Since it writes the mode, this belongs to whoever owns it — in practice the
 * settings panel. A component that only changes pictures should use
 * cinnamon_bg_list_save_pictures() instead, so it cannot write a mode it
 * never meant to change.
 *
 * Does not emit #CinnamonBgList::changed for its own writes.
 */
void
cinnamon_bg_list_save (CinnamonBgList *self)
{
    GVariantBuilder b;
    guint n;

    /* Don't reload ourselves from the writes we're making (both keys). */
    if (self->changed_id)
        g_signal_handler_block (self->settings, self->changed_id);
    if (self->changed_mode_id)
        g_signal_handler_block (self->settings, self->changed_mode_id);

    g_settings_set_string (self->settings, "background-mode", mode_to_nick (self->mode));

    g_variant_builder_init (&b, G_VARIANT_TYPE ("aa{sv}"));
    n = g_list_model_get_n_items (G_LIST_MODEL (self->items));
    for (guint i = 0; i < n; i++) {
        g_autoptr(CinnamonBgItem) item = g_list_model_get_item (G_LIST_MODEL (self->items), i);
        g_variant_builder_add_value (&b, cinnamon_bg_item_to_variant (item));
    }
    g_settings_set_value (self->settings, "picture-uri-list", g_variant_builder_end (&b));

    if (self->changed_id)
        g_signal_handler_unblock (self->settings, self->changed_id);
    if (self->changed_mode_id)
        g_signal_handler_unblock (self->settings, self->changed_mode_id);
}

/**
 * cinnamon_bg_list_set_single_uri:
 * @self: a #CinnamonBgList
 * @uri: the picture URI to show on every monitor
 *
 * Replaces the entire configuration with one zoomed picture shown on every
 * monitor, and saves.
 *
 * This is the "set as wallpaper" path: it discards any per-monitor layout and
 * resets #CinnamonBgList:mode to %CINNAMON_BG_MODE_MIRROR, so it is a blunt
 * instrument. Use cinnamon_bg_list_set_single_item() to control more than the
 * URI; to change one monitor's picture without disturbing the rest, mutate
 * that entry in cinnamon_bg_list_get_items() and call
 * cinnamon_bg_list_save_pictures().
 */
void
cinnamon_bg_list_set_single_uri (CinnamonBgList *self, const char *uri)
{
    g_autoptr(CinnamonBgItem) item = cinnamon_bg_item_new ();

    g_object_set (item,
                  "picture-uri", uri,
                  "picture-options", CINNAMON_BG_PLACEMENT_ZOOM,
                  NULL);

    cinnamon_bg_list_set_single_item (self, item);
}

/**
 * cinnamon_bg_list_set_single_item:
 * @self: a #CinnamonBgList
 * @item: (transfer none): the #CinnamonBgItem to show on every monitor
 *
 * Replaces the entire configuration with @item shown on every monitor, and
 * saves.
 *
 * This is the richer form of cinnamon_bg_list_set_single_uri() for callers
 * that have more than a URI — construct an item with whatever placement,
 * colours or slideshow fields you need and it becomes the whole background.
 * Like that function it discards any per-monitor layout and resets
 * #CinnamonBgList:mode to %CINNAMON_BG_MODE_MIRROR.
 *
 * The list takes its own reference on @item, which becomes the entry
 * cinnamon_bg_list_get_single() returns.
 */
void
cinnamon_bg_list_set_single_item (CinnamonBgList *self, CinnamonBgItem *item)
{
    g_list_store_remove_all (self->items);
    g_list_store_append (self->items, item);
    self->mode = CINNAMON_BG_MODE_MIRROR;

    cinnamon_bg_list_save (self);
}

/**
 * cinnamon_bg_list_save_pictures:
 * @self: a #CinnamonBgList
 *
 * Writes `picture-uri-list` only, leaving `background-mode` untouched.
 *
 * This is the write path for everything that is not the settings panel. Unlike
 * cinnamon_bg_list_save() it cannot clobber the mode, so it is safe to call
 * from a component that does not own it — notably the slideshow daemon, which
 * would otherwise downgrade a spanned desktop to mirrored on every rotation.
 *
 * The whole list is serialised, so entries for monitors that are not currently
 * connected are preserved. Does not emit #CinnamonBgList::changed for its own
 * write.
 */
void
cinnamon_bg_list_save_pictures (CinnamonBgList *self)
{
    GVariantBuilder b;
    guint n;

    /* Write ONLY picture-uri-list — never background-mode (the settings panel
       owns that; rewriting it every tick churns our own changed handlers). */
    if (self->changed_id)
        g_signal_handler_block (self->settings, self->changed_id);

    g_variant_builder_init (&b, G_VARIANT_TYPE ("aa{sv}"));
    n = g_list_model_get_n_items (G_LIST_MODEL (self->items));
    for (guint i = 0; i < n; i++) {
        g_autoptr(CinnamonBgItem) it = g_list_model_get_item (G_LIST_MODEL (self->items), i);
        g_variant_builder_add_value (&b, cinnamon_bg_item_to_variant (it));
    }
    g_settings_set_value (self->settings, "picture-uri-list", g_variant_builder_end (&b));

    if (self->changed_id)
        g_signal_handler_unblock (self->settings, self->changed_id);
}

/**
 * cinnamon_bg_list_get_items:
 * @self: a #CinnamonBgList
 *
 * Returns: (transfer none): the per-monitor entries as a #GListModel of
 *   #CinnamonBgItem, owned by @self.
 */
GListModel *
cinnamon_bg_list_get_items (CinnamonBgList *self)
{
    return G_LIST_MODEL (self->items);
}

/**
 * cinnamon_bg_list_get_single:
 * @self: a #CinnamonBgList
 *
 * Returns: (transfer none): the representative background — `items[0]` when the
 *   list is non-empty (mutating it mutates that list entry), else the cached
 *   flat-key/default item. Owned by @self.
 */
CinnamonBgItem *
cinnamon_bg_list_get_single (CinnamonBgList *self)
{
    GListModel *items = G_LIST_MODEL (self->items);

    if (g_list_model_get_n_items (items) > 0) {
        g_autoptr(CinnamonBgItem) first = g_list_model_get_item (items, 0);
        g_set_object (&self->single, first);   /* cache = list[0] */
    }
    /* else: self->single keeps the last flat-key/default from load_single */

    return self->single;
}

static CinnamonBgItem *
find_item (GListModel *items, const char *connector)
{
    guint n = g_list_model_get_n_items (items);

    for (guint i = 0; i < n; i++) {
        CinnamonBgItem *it = g_list_model_get_item (items, i);   /* owned */

        if (g_strcmp0 (cinnamon_bg_item_get_connector (it), connector) == 0)
            return it;                                           /* transfer */

        g_object_unref (it);
    }

    return NULL;
}

static CinnamonBgItem *
find_item_by_index (GListModel *items, int index)
{
    guint n = g_list_model_get_n_items (items);

    if (index < 0)
        return NULL;

    for (guint i = 0; i < n; i++) {
        CinnamonBgItem *it = g_list_model_get_item (items, i);   /* owned */

        if (cinnamon_bg_item_get_index (it) == index)
            return it;                                           /* transfer */

        g_object_unref (it);
    }

    return NULL;
}

static void
fill_with_single (CinnamonBgList *self, GListStore *out, guint n)
{
    CinnamonBgItem *single = cinnamon_bg_list_get_single (self);

    for (guint i = 0; i < n; i++)
        g_list_store_append (out, single);
}

/**
 * cinnamon_bg_list_resolve:
 * @self: a #CinnamonBgList
 * @connectors: (array length=n) (element-type utf8): monitor connectors, left-to-right by x
 * @indices: (array length=n) (nullable): matching logical-monitor indices, or %NULL
 * @n: number of connectors
 *
 * Matches each monitor to a stored entry by connector, falling back to the
 * logical-monitor index (when @indices is given) so a per-monitor layout
 * survives connector-name changes across X11/Wayland sessions.
 *
 * Returns: (transfer full): a #GListModel of n #CinnamonBgItem, one per connector.
 */
GListModel *
cinnamon_bg_list_resolve (CinnamonBgList *self, const char * const *connectors,
                          const int *indices, guint n)
{
    GListStore *out = g_list_store_new (CINNAMON_TYPE_BG_ITEM);

    /* Mirror and spanned both show the representative entry on every monitor;
       they diverge only in the renderer. */
    if (self->mode != CINNAMON_BG_MODE_INDEPENDENT) {
        fill_with_single (self, out, n);
        return G_LIST_MODEL (out);
    }

    GListModel *items = G_LIST_MODEL (self->items);
    CinnamonBgItem **matched = g_new0 (CinnamonBgItem *, n);   /* owned refs or NULL */
    gboolean any = FALSE;

    for (guint i = 0; i < n; i++) {
        matched[i] = find_item (items, connectors[i]);
        if (!matched[i] && indices)
            matched[i] = find_item_by_index (items, indices[i]);
        if (matched[i])
            any = TRUE;
    }

    if (!any) {
        fill_with_single (self, out, n);
        g_free (matched);
        return G_LIST_MODEL (out);
    }

    CinnamonBgItem **resolved = g_new0 (CinnamonBgItem *, n);  /* borrowed view */
    CinnamonBgItem *last = NULL;

    for (guint i = 0; i < n; i++) {
        if (matched[i])
            last = matched[i];
        resolved[i] = matched[i] ? matched[i] : last;
    }

    CinnamonBgItem *next = NULL;

    for (guint i = n; i-- > 0; ) {
        if (matched[i])
            next = matched[i];
        if (!resolved[i])
            resolved[i] = next;
    }

    for (guint i = 0; i < n; i++)
        g_list_store_append (out, resolved[i]);                 /* append takes its own ref */

    for (guint i = 0; i < n; i++)
        g_clear_object (&matched[i]);

    g_free (matched);
    g_free (resolved);

    return G_LIST_MODEL (out);
}

static void
on_settings_changed (GSettings *s, const char *key, CinnamonBgList *self)
{
    cinnamon_bg_list_load (self);
}

static void
cinnamon_bg_list_get_property (GObject *o, guint id, GValue *v, GParamSpec *p)
{
    CinnamonBgList *self = CINNAMON_BG_LIST (o);

    if (id == PROP_MODE)
        g_value_set_enum (v, self->mode);
    else
        G_OBJECT_WARN_INVALID_PROPERTY_ID (o, id, p);
}

static void
cinnamon_bg_list_set_property (GObject *o, guint id, const GValue *v, GParamSpec *p)
{
    CinnamonBgList *self = CINNAMON_BG_LIST (o);

    if (id == PROP_MODE)
        self->mode = g_value_get_enum (v);
    else
        G_OBJECT_WARN_INVALID_PROPERTY_ID (o, id, p);
}

static void
cinnamon_bg_list_finalize (GObject *o)
{
    CinnamonBgList *self = CINNAMON_BG_LIST (o);

    if (self->settings && self->changed_id)
        g_clear_signal_handler (&self->changed_id, self->settings);
    if (self->settings && self->changed_mode_id)
        g_clear_signal_handler (&self->changed_mode_id, self->settings);

    g_clear_object (&self->settings);
    g_clear_object (&self->single);
    g_clear_object (&self->items);

    G_OBJECT_CLASS (cinnamon_bg_list_parent_class)->finalize (o);
}

/**
 * CinnamonBgList:mode:
 *
 * How the background behaves, mirroring the `background-mode` GSettings key.
 *
 * Read it to tell mirror from spanned — the renderer does exactly that to
 * decide whether to paint across the monitor union. Setting it only affects
 * resolution until it is written out, and only cinnamon_bg_list_save() writes
 * it.
 */

static void
cinnamon_bg_list_class_init (CinnamonBgListClass *klass)
{
    GObjectClass *oc = G_OBJECT_CLASS (klass);

    oc->finalize = cinnamon_bg_list_finalize;
    oc->get_property = cinnamon_bg_list_get_property;
    oc->set_property = cinnamon_bg_list_set_property;

    props[PROP_MODE] = g_param_spec_enum ("mode", "Mode",
                                          "How monitors are matched to entries when resolving",
                                          CINNAMON_TYPE_BG_MODE, CINNAMON_BG_MODE_MIRROR,
                                          G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);
    g_object_class_install_properties (oc, N_PROPS, props);

    /**
     * CinnamonBgList::changed:
     * @self: the #CinnamonBgList
     *
     * Emitted when the stored configuration has been reloaded, because either
     * `picture-uri-list` or `background-mode` changed.
     *
     * The list has already reloaded by the time this runs, so a handler should
     * simply re-resolve and repaint. Entry objects are replaced on reload, so
     * do not cache #CinnamonBgItem pointers across it — look them up again.
     *
     * Writes made through this list do not emit this signal, so you will not
     * be notified of your own changes.
     */
    sigs[SIG_CHANGED] = g_signal_new ("changed", G_TYPE_FROM_CLASS (klass),
                                      G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL,
                                      G_TYPE_NONE, 0);
}

static void
cinnamon_bg_list_init (CinnamonBgList *self)
{
    self->single = cinnamon_bg_item_new ();
    self->items = g_list_store_new (CINNAMON_TYPE_BG_ITEM);
    self->mode = CINNAMON_BG_MODE_MIRROR;
}

/**
 * cinnamon_bg_list_new:
 *
 * Creates a list backed by the `org.cinnamon.desktop.background` GSettings —
 * the only schema the background model lives in — and loads it.
 *
 * The list watches the `picture-uri-list` and `background-mode` keys,
 * reloading and emitting #CinnamonBgList::changed whenever either changes.
 *
 * Returns: (transfer full): a new #CinnamonBgList
 */
CinnamonBgList *
cinnamon_bg_list_new (void)
{
    CinnamonBgList *self = g_object_new (CINNAMON_TYPE_BG_LIST, NULL);

    self->settings = g_settings_new ("org.cinnamon.desktop.background");
    self->changed_id = g_signal_connect (self->settings, "changed::picture-uri-list",
                                         G_CALLBACK (on_settings_changed), self);
    self->changed_mode_id = g_signal_connect (self->settings, "changed::background-mode",
                                              G_CALLBACK (on_settings_changed), self);
    cinnamon_bg_list_load (self);

    return self;
}
