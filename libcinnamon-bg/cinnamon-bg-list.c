#include "cinnamon-bg-list.h"
#include "cinnamon-bg-private.h"
#include "cinnamon-bg-enum-types.h"

/**
 * SECTION:cinnamon-bg-list
 * @title: CinnamonBgList
 * @short_description: The stored background configuration
 * @see_also: #CinnamonBgItem, #CinnamonBgMonitors
 *
 * A #CinnamonBgList is the whole desktop background configuration: the
 * `picture-uri-list` and `background-mode` keys of a
 * `org.cinnamon.desktop.background` #GSettings, loaded into a #GListModel of
 * #CinnamonBgItem entries — the list itself is the model.
 *
 * It reloads itself when either of those keys changes underneath it and emits
 * #CinnamonBgList::changed, so consumers can simply connect and repaint. Its
 * own writes do not re-emit, so a component that saves does not process its
 * own change.
 *
 * ## Reading
 *
 * Do not walk the stored entries to decide what a monitor should show. Call
 * cinnamon_bg_list_resolve() and index into the result alongside
 * cinnamon_bg_list_get_monitors(): it applies the connector/index/inherit
 * match chain and honours #CinnamonBgList:mode for you, which is what the
 * renderer paints.
 *
 * ## Writing
 *
 * Look an entry up with cinnamon_bg_list_get_item_for_connector() (or add one
 * with cinnamon_bg_list_add_item()), mutate it, and persist with
 * cinnamon_bg_list_save_pictures(), which writes `picture-uri-list` only, so
 * no component can clobber a mode it does not own.
 * cinnamon_bg_list_set_single_uri() and cinnamon_bg_list_set_single_item()
 * replace the whole configuration.
 *
 * The mode is never written through the list: `background-mode` is a plain
 * GSettings key, so whoever owns it (the settings panel) writes the key
 * directly and every list reloads.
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
    CinnamonBgMonitors *monitors;   /* the shared layout, built on first use */
    gulong monitors_changed_id; /* forwards it as ::monitors-changed */
    gulong changed_id;          /* changed::picture-uri-list */
    gulong changed_mode_id;     /* changed::background-mode */
};

static GType
cinnamon_bg_list_model_get_item_type (GListModel *model)
{
    return CINNAMON_TYPE_BG_ITEM;
}

static guint
cinnamon_bg_list_model_get_n_items (GListModel *model)
{
    CinnamonBgList *self = CINNAMON_BG_LIST (model);

    return g_list_model_get_n_items (G_LIST_MODEL (self->items));
}

static gpointer
cinnamon_bg_list_model_get_item (GListModel *model, guint position)
{
    CinnamonBgList *self = CINNAMON_BG_LIST (model);

    return g_list_model_get_item (G_LIST_MODEL (self->items), position);
}

static void
cinnamon_bg_list_model_init (GListModelInterface *iface)
{
    iface->get_item_type = cinnamon_bg_list_model_get_item_type;
    iface->get_n_items = cinnamon_bg_list_model_get_n_items;
    iface->get_item = cinnamon_bg_list_model_get_item;
}

G_DEFINE_FINAL_TYPE_WITH_CODE (CinnamonBgList, cinnamon_bg_list, G_TYPE_OBJECT,
                               G_IMPLEMENT_INTERFACE (G_TYPE_LIST_MODEL, cinnamon_bg_list_model_init))

enum {
    PROP_0,
    PROP_MODE,
    N_PROPS
};
static GParamSpec *props[N_PROPS];

enum {
    SIG_CHANGED,
    SIG_MONITORS_CHANGED,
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
    g_autoptr(CinnamonBgItem) item = cinnamon_bg_item_new_from_variant (v);
    g_set_object (&self->single, item);
}

/* Reloads the configuration from GSettings, discarding any unsaved changes.
   Called by constructed() and whenever a watched key changes. Existing
   CinnamonBgItem objects are replaced, so pointers into the list become
   stale. Emits ::changed. */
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

/* Writes both background-mode (from the cached mode) and picture-uri-list.
   set_single_item() is the only caller — everything else goes through
   cinnamon_bg_list_save_pictures() so it cannot write a mode it never meant
   to change. Does not emit ::changed for its own writes. */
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
 * the entry from cinnamon_bg_list_get_item_for_connector() and call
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
    /* Hold @item across remove_all: the caller's pointer may be a borrowed
       list entry whose only reference is the store's. */
    g_object_ref (item);
    g_list_store_remove_all (self->items);
    g_list_store_append (self->items, item);
    g_object_unref (item);
    self->mode = CINNAMON_BG_MODE_MIRROR;

    cinnamon_bg_list_save (self);
}

/**
 * cinnamon_bg_list_save_pictures:
 * @self: a #CinnamonBgList
 *
 * Writes `picture-uri-list` only, leaving `background-mode` untouched.
 *
 * This is the write path for picture changes: it cannot clobber the mode, so
 * it is safe to call from a component that does not own it — notably the
 * slideshow daemon, which would otherwise downgrade a spanned desktop to
 * mirrored on every rotation. Mode changes are made by writing the
 * `background-mode` GSettings key directly.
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
 * cinnamon_bg_list_add_item:
 * @self: a #CinnamonBgList
 * @item: (transfer none): the entry to add
 *
 * Adds @item, replacing any existing entry with the same connector in place,
 * so one connector never has two entries. The representative entry of a
 * mirrored or spanned configuration has an empty connector and upserts the
 * same way. Adding an item that is already stored does nothing.
 *
 * In-memory only: call cinnamon_bg_list_save_pictures() to persist.
 */
void
cinnamon_bg_list_add_item (CinnamonBgList *self, CinnamonBgItem *item)
{
    guint n = g_list_model_get_n_items (G_LIST_MODEL (self->items));

    for (guint i = 0; i < n; i++) {
        g_autoptr(CinnamonBgItem) it = g_list_model_get_item (G_LIST_MODEL (self->items), i);

        if (it == item)
            return;

        if (g_strcmp0 (cinnamon_bg_item_get_connector (it),
                       cinnamon_bg_item_get_connector (item)) == 0) {
            gpointer replacement = item;

            g_list_store_splice (self->items, i, 1, &replacement, 1);
            return;
        }
    }

    g_list_store_append (self->items, item);
}

/**
 * cinnamon_bg_list_remove_item:
 * @self: a #CinnamonBgList
 * @item: (transfer none): the entry to remove
 *
 * Removes @item from the list if it is stored; does nothing otherwise. This is
 * for deliberately discarding an entry — for example the settings panel
 * sweeping entries of no-longer-present monitors on a mode switch. Nothing in
 * the library removes entries on its own: an unplugged monitor's entry
 * normally survives so its layout returns with it.
 *
 * In-memory only: call cinnamon_bg_list_save_pictures() to persist.
 */
void
cinnamon_bg_list_remove_item (CinnamonBgList *self, CinnamonBgItem *item)
{
    guint n = g_list_model_get_n_items (G_LIST_MODEL (self->items));

    for (guint i = 0; i < n; i++) {
        g_autoptr(CinnamonBgItem) it = g_list_model_get_item (G_LIST_MODEL (self->items), i);

        if (it == item) {
            g_list_store_remove (self->items, i);
            return;
        }
    }
}

/**
 * cinnamon_bg_list_get_item_for_connector:
 * @self: a #CinnamonBgList
 * @connector: the monitor connector to look up
 *
 * Finds the stored entry configured for @connector, if any. This is a lookup
 * into the stored configuration, not a match — for "what should this monitor
 * show" use cinnamon_bg_list_resolve(), which also applies the index fallback
 * and neighbour inheritance.
 *
 * Returns: (transfer none) (nullable): the entry for @connector, owned by
 *   @self, or %NULL if none is stored
 */
CinnamonBgItem *
cinnamon_bg_list_get_item_for_connector (CinnamonBgList *self, const char *connector)
{
    CinnamonBgItem *item = find_item (G_LIST_MODEL (self->items), connector);

    if (item)
        g_object_unref (item);   /* the store's ref keeps it alive */

    return item;
}

/**
 * cinnamon_bg_list_get_single:
 * @self: a #CinnamonBgList
 *
 * Returns: (transfer none): the representative background — the entry with no
 *   connector, which is what mirror and spanned show on every monitor
 *   (mutating it mutates that list entry). Falls back to the head of the list,
 *   then to the cached flat-key/default item. Owned by @self.
 */
CinnamonBgItem *
cinnamon_bg_list_get_single (CinnamonBgList *self)
{
    GListModel *items = G_LIST_MODEL (self->items);
    guint n = g_list_model_get_n_items (items);

    /* The entry with no connector, not items[0]: which entry is first is an
       artefact of insertion order and invisible to anyone reading the stored
       list, so identifying it by content keeps mirror and spanned from
       silently picking up whichever per-monitor entry happens to lead. */
    for (guint i = 0; i < n; i++) {
        g_autoptr(CinnamonBgItem) it = g_list_model_get_item (items, i);
        const char *connector = cinnamon_bg_item_get_connector (it);

        if (connector == NULL || connector[0] == '\0') {
            g_set_object (&self->single, it);
            return self->single;
        }
    }

    /* No representative stored: fall back to the head so a list written by an
       older version, or one holding only per-monitor entries, still shows
       something rather than the flat-key default. */
    if (n > 0) {
        g_autoptr(CinnamonBgItem) first = g_list_model_get_item (items, 0);
        g_set_object (&self->single, first);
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

static void
on_monitors_changed (CinnamonBgMonitors *monitors G_GNUC_UNUSED, CinnamonBgList *self)
{
    g_signal_emit (self, sigs[SIG_MONITORS_CHANGED], 0);
}

/**
 * cinnamon_bg_list_get_monitors:
 * @self: a #CinnamonBgList
 *
 * Gets the monitor layout this list resolves against.
 *
 * The object is shared process-wide (see cinnamon_bg_monitors_get_default())
 * and built on the first call, so a component that has a list never has to
 * construct one itself. Use this to read a monitor's connector, index or
 * display name; to be told when the layout changes, connect to
 * #CinnamonBgList::monitors-changed rather than to this object, so that a
 * handler outlives neither the object it is connected to nor the list.
 *
 * Loading is asynchronous, so a freshly built layout is empty and fills in
 * once the window manager answers.
 *
 * Returns: (transfer none): the #CinnamonBgMonitors, owned by @self
 */
CinnamonBgMonitors *
cinnamon_bg_list_get_monitors (CinnamonBgList *self)
{
    if (!self->monitors) {
        self->monitors = cinnamon_bg_monitors_get_default ();
        self->monitors_changed_id = g_signal_connect (self->monitors, "changed",
                                                      G_CALLBACK (on_monitors_changed), self);
    }

    return self->monitors;
}

/**
 * cinnamon_bg_list_resolve:
 * @self: a #CinnamonBgList
 *
 * Decides what each connected monitor should show.
 *
 * Returns one entry per monitor, in cinnamon_bg_list_get_monitors()' order, so
 * the two can be walked together. In mirror and spanned modes every monitor
 * gets the representative entry (cinnamon_bg_list_get_single()). In
 * independent mode each monitor is matched to a stored entry by connector,
 * falling back to the logical-monitor index so a per-monitor layout survives
 * connector-name changes across X11/Wayland sessions; an unconfigured monitor
 * inherits its nearest matched neighbour (left preferred, then right), and if
 * nothing matches at all every monitor gets the representative entry.
 *
 * The layout loads asynchronously, so this resolves nothing until the window
 * manager has answered — connect to #CinnamonBgList::monitors-changed and
 * resolve again from there.
 *
 * The result is for reading: its entries are the live stored items, and one
 * item can stand in for several monitors (all of them, in mirror mode), so
 * mutating a result entry edits the stored configuration everywhere it
 * appears. To edit one monitor, look its entry up with
 * cinnamon_bg_list_get_item_for_connector() — adding one with
 * cinnamon_bg_list_add_item() if it does not exist yet — and mutate that.
 *
 * Returns: (transfer full): a #GListModel of #CinnamonBgItem, one per monitor.
 */
GListModel *
cinnamon_bg_list_resolve (CinnamonBgList *self)
{
    GListModel *monitors = G_LIST_MODEL (cinnamon_bg_list_get_monitors (self));

    return cinnamon_bg_list_resolve_for_monitors (self, monitors);
}

GListModel *
cinnamon_bg_list_resolve_for_monitors (CinnamonBgList *self, GListModel *monitors)
{
    GListStore *out = g_list_store_new (CINNAMON_TYPE_BG_ITEM);
    guint n = g_list_model_get_n_items (monitors);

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
        g_autoptr(CinnamonBgMonitorInfo) info = g_list_model_get_item (monitors, i);
        g_autofree char *connector = NULL;
        int index = -1;

        g_object_get (info, "connector", &connector, "index", &index, NULL);

        /* An empty connector must not be looked up by name: the representative
           entry carries one, so it would match every unnamed monitor. */
        if (connector && connector[0] != '\0')
            matched[i] = find_item (items, connector);
        if (!matched[i])
            matched[i] = find_item_by_index (items, index);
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

/* In constructed rather than cinnamon_bg_list_new() so a List built with
   g_object_new — the path bindings can take — is fully set up too. */
static void
cinnamon_bg_list_constructed (GObject *o)
{
    CinnamonBgList *self = CINNAMON_BG_LIST (o);

    G_OBJECT_CLASS (cinnamon_bg_list_parent_class)->constructed (o);

    self->settings = g_settings_new ("org.cinnamon.desktop.background");
    self->changed_id = g_signal_connect (self->settings, "changed::picture-uri-list",
                                         G_CALLBACK (on_settings_changed), self);
    self->changed_mode_id = g_signal_connect (self->settings, "changed::background-mode",
                                              G_CALLBACK (on_settings_changed), self);
    cinnamon_bg_list_load (self);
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

    if (self->monitors && self->monitors_changed_id)
        g_clear_signal_handler (&self->monitors_changed_id, self->monitors);

    g_clear_object (&self->monitors);

    G_OBJECT_CLASS (cinnamon_bg_list_parent_class)->finalize (o);
}

/**
 * CinnamonBgList:mode:
 *
 * How the background behaves, mirroring the `background-mode` GSettings key.
 *
 * Read it to tell mirror from spanned — the renderer does exactly that to
 * decide whether to paint across the monitor union. It is read-only: to
 * change the mode, write the `background-mode` GSettings key and the list
 * reloads.
 */

static void
cinnamon_bg_list_class_init (CinnamonBgListClass *klass)
{
    GObjectClass *oc = G_OBJECT_CLASS (klass);

    oc->constructed = cinnamon_bg_list_constructed;
    oc->finalize = cinnamon_bg_list_finalize;
    oc->get_property = cinnamon_bg_list_get_property;

    props[PROP_MODE] = g_param_spec_enum ("mode",
                                          "Mode",
                                          "How monitors are matched to entries when resolving",
                                          CINNAMON_TYPE_BG_MODE,
                                          CINNAMON_BG_MODE_MIRROR,
                                          G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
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

    /**
     * CinnamonBgList::monitors-changed:
     * @self: the #CinnamonBgList
     *
     * Emitted when the monitor layout has been reloaded: the initial
     * asynchronous load, a hotplug, or the window manager appearing on the
     * bus. A handler should re-resolve and repaint.
     *
     * This is #CinnamonBgMonitors::changed forwarded, so that a component
     * connects to one object and, more to the point, disconnects from one
     * object -- the layout belongs to the list and dies with it.
     *
     * It is separate from #CinnamonBgList::changed because the two mean
     * different things: the stored configuration changing is not the same
     * event as the set of monitors changing, and a component may well want to
     * do different work for each.
     *
     * The layout is built on first use, so this cannot fire until something
     * has asked for it -- cinnamon_bg_list_resolve() or
     * cinnamon_bg_list_get_monitors(). Connecting alone does not start it, the
     * same way a #GSettings that nobody reads never reports a change. In
     * practice anything that cares has already resolved once, but a component
     * that means to sit and wait for a hotplug must resolve first.
     */
    sigs[SIG_MONITORS_CHANGED] = g_signal_new ("monitors-changed", G_TYPE_FROM_CLASS (klass),
                                               G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL,
                                               G_TYPE_NONE, 0);
}

static void
on_store_items_changed (GListModel *store, guint position, guint removed,
                        guint added, CinnamonBgList *self)
{
    g_list_model_items_changed (G_LIST_MODEL (self), position, removed, added);
}

static void
cinnamon_bg_list_init (CinnamonBgList *self)
{
    self->single = cinnamon_bg_item_new ();
    self->items = g_list_store_new (CINNAMON_TYPE_BG_ITEM);
    self->mode = CINNAMON_BG_MODE_MIRROR;

    g_signal_connect (self->items, "items-changed",
                      G_CALLBACK (on_store_items_changed), self);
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
    return g_object_new (CINNAMON_TYPE_BG_LIST, NULL);
}
