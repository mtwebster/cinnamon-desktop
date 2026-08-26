#include "cinnamon-bg-monitors.h"

/**
 * SECTION:cinnamon-bg-monitor-info
 * @title: CinnamonBgMonitorInfo
 * @short_description: One connected monitor
 * @see_also: #CinnamonBgMonitors, #CinnamonBgItem
 *
 * A #CinnamonBgMonitorInfo describes one monitor that is currently connected,
 * as reported by the window manager. They are obtained from
 * #CinnamonBgMonitors rather than constructed.
 *
 * Only three of its fields matter to the background model:
 * #CinnamonBgMonitorInfo:connector and #CinnamonBgMonitorInfo:index are what
 * cinnamon_bg_list_resolve() matches a #CinnamonBgItem on, and
 * #CinnamonBgMonitorInfo:x is what you sort by to get the left-to-right order
 * that resolve expects. #CinnamonBgMonitorInfo:display-name is there for
 * labelling a monitor in a UI.
 *
 * The index is the window manager's logical-monitor index. It is stable in a
 * way connector names are not — some drivers rename connectors between X11 and
 * Wayland sessions — which is why a #CinnamonBgItem stores it as a matching
 * fallback.
 */

/* ---------- CinnamonBgMonitorInfo ---------- */

struct _CinnamonBgMonitorInfo {
    GObject parent_instance;
    char *connector;
    char *model;
    char *display_name;
    int x;
    int y;
    int index;
};

G_DEFINE_FINAL_TYPE (CinnamonBgMonitorInfo, cinnamon_bg_monitor_info, G_TYPE_OBJECT)

enum {
    INFO_PROP_0,
    INFO_PROP_CONNECTOR,
    INFO_PROP_MODEL,
    INFO_PROP_DISPLAY_NAME,
    INFO_PROP_X,
    INFO_PROP_Y,
    INFO_PROP_INDEX,
    N_INFO_PROPS
};
static GParamSpec *info_props[N_INFO_PROPS];

static void
cinnamon_bg_monitor_info_finalize (GObject *o)
{
    CinnamonBgMonitorInfo *self = CINNAMON_BG_MONITOR_INFO (o);

    g_free (self->connector);
    g_free (self->model);
    g_free (self->display_name);

    G_OBJECT_CLASS (cinnamon_bg_monitor_info_parent_class)->finalize (o);
}

static void
cinnamon_bg_monitor_info_get_property (GObject *o, guint id, GValue *v, GParamSpec *p)
{
    CinnamonBgMonitorInfo *self = CINNAMON_BG_MONITOR_INFO (o);

    switch (id) {
    case INFO_PROP_CONNECTOR:
        g_value_set_string (v, self->connector);
        break;
    case INFO_PROP_MODEL:
        g_value_set_string (v, self->model);
        break;
    case INFO_PROP_DISPLAY_NAME:
        g_value_set_string (v, self->display_name);
        break;
    case INFO_PROP_X:
        g_value_set_int (v, self->x);
        break;
    case INFO_PROP_Y:
        g_value_set_int (v, self->y);
        break;
    case INFO_PROP_INDEX:
        g_value_set_int (v, self->index);
        break;
    default:
        G_OBJECT_WARN_INVALID_PROPERTY_ID (o, id, p);
    }
}

static void
cinnamon_bg_monitor_info_set_property (GObject *o, guint id, const GValue *v, GParamSpec *p)
{
    CinnamonBgMonitorInfo *self = CINNAMON_BG_MONITOR_INFO (o);

    switch (id) {
    case INFO_PROP_CONNECTOR:
        g_free (self->connector);
        self->connector = g_value_dup_string (v);
        break;
    case INFO_PROP_MODEL:
        g_free (self->model);
        self->model = g_value_dup_string (v);
        break;
    case INFO_PROP_DISPLAY_NAME:
        g_free (self->display_name);
        self->display_name = g_value_dup_string (v);
        break;
    case INFO_PROP_X:
        self->x = g_value_get_int (v);
        break;
    case INFO_PROP_Y:
        self->y = g_value_get_int (v);
        break;
    case INFO_PROP_INDEX:
        self->index = g_value_get_int (v);
        break;
    default:
        G_OBJECT_WARN_INVALID_PROPERTY_ID (o, id, p);
    }
}

/**
 * CinnamonBgMonitorInfo:connector:
 *
 * The monitor's connector, for example `eDP-1`.
 *
 * This is the key a #CinnamonBgItem is matched on, so it is what you pass to
 * cinnamon_bg_list_resolve().
 */

/**
 * CinnamonBgMonitorInfo:index:
 *
 * The window manager's logical-monitor index for this monitor.
 *
 * Unlike a connector name this is stable across X11 and Wayland sessions, so
 * it is stored on a #CinnamonBgItem and used as the fallback when no connector
 * matches. Pass it to cinnamon_bg_list_resolve() alongside the connector.
 */

/**
 * CinnamonBgMonitorInfo:display-name:
 *
 * A human-readable name for the monitor, as the window manager presents it —
 * for example `Built-in display` for a laptop panel, or a vendor and size such
 * as `Dell 24"`.
 *
 * Suitable for showing in a UI, and preferable to assembling a name yourself
 * so that it matches what the display settings show.
 */

/**
 * CinnamonBgMonitorInfo:model:
 *
 * The monitor's model, or `""` if unknown.
 *
 * A fallback for labelling when #CinnamonBgMonitorInfo:display-name is empty;
 * prefer that property.
 */

/**
 * CinnamonBgMonitorInfo:x:
 *
 * The monitor's x position in the desktop layout.
 *
 * Sort by this to get monitors in left-to-right order, which is the order
 * cinnamon_bg_list_resolve() expects for neighbour inheritance to pick the
 * correct neighbour.
 */

static void
cinnamon_bg_monitor_info_class_init (CinnamonBgMonitorInfoClass *klass)
{
    GObjectClass *oc = G_OBJECT_CLASS (klass);

    oc->finalize = cinnamon_bg_monitor_info_finalize;
    oc->get_property = cinnamon_bg_monitor_info_get_property;
    oc->set_property = cinnamon_bg_monitor_info_set_property;

    info_props[INFO_PROP_CONNECTOR] =
        g_param_spec_string ("connector",
                             "Connector",
                             "The monitor's connector, e.g. eDP-1",
                             "",
                             G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS);

    info_props[INFO_PROP_MODEL] =
        g_param_spec_string ("model",
                             "Model",
                             "The monitor's model",
                             "",
                             G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS);

    info_props[INFO_PROP_DISPLAY_NAME] =
        g_param_spec_string ("display-name",
                             "Display name",
                             "Human-readable monitor name, e.g. 'Built-in display'",
                             "",
                             G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS);

    info_props[INFO_PROP_X] =
        g_param_spec_int ("x",
                          "X",
                          "The monitor's x position in the layout",
                          G_MININT, G_MAXINT, 0,
                          G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS);

    info_props[INFO_PROP_Y] =
        g_param_spec_int ("y",
                          "Y",
                          "The monitor's y position in the layout",
                          G_MININT, G_MAXINT, 0,
                          G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS);

    info_props[INFO_PROP_INDEX] =
        g_param_spec_int ("index",
                          "Index",
                          "The window manager's logical-monitor index",
                          -1, G_MAXINT, -1,
                          G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS);

    g_object_class_install_properties (oc, N_INFO_PROPS, info_props);
}

static void
cinnamon_bg_monitor_info_init (CinnamonBgMonitorInfo *self)
{
}

static CinnamonBgMonitorInfo *
info_new (const char *connector, const char *model, const char *display_name,
          int x, int y, int index)
{
    return g_object_new (CINNAMON_TYPE_BG_MONITOR_INFO,
                         "connector", connector,
                         "model", model,
                         "display-name", display_name,
                         "x", x,
                         "y", y,
                         "index", index,
                         NULL);
}

/* ---------- CinnamonBgMonitors ---------- */

/**
 * SECTION:cinnamon-bg-monitors
 * @title: CinnamonBgMonitors
 * @short_description: The current monitor layout
 * @see_also: #CinnamonBgMonitorInfo, #CinnamonBgList
 *
 * #CinnamonBgMonitors is a #GListModel of #CinnamonBgMonitorInfo — the
 * monitors that are currently connected. It is what cinnamon_bg_list_resolve()
 * matches stored entries against, and it gets there without depending on a
 * toolkit: the information comes from the window manager's `DisplayConfig`
 * D-Bus interface rather than from GDK.
 *
 * A #CinnamonBgList builds one lazily and hands it out from
 * cinnamon_bg_list_get_monitors(), so constructing this directly is only for a
 * component that has no list of its own.
 *
 * Loading is asynchronous. A newly constructed object is empty and fills in
 * once the window manager answers, so connect to #CinnamonBgMonitors::changed
 * and build your layout from there rather than reading the model immediately
 * — or, if you have a list, to #CinnamonBgList::monitors-changed, which is
 * this signal forwarded. It also fires for hotplugs, and when the window
 * manager appears on the bus, which matters at login when a background
 * component can easily start first.
 */

struct _CinnamonBgMonitors {
    GObject parent_instance;
    GListStore *monitors;
    GDBusProxy *proxy;
    GCancellable *cancellable;
};

/* A connector's slot in the layout, gathered from the logical monitors. */
typedef struct {
    int x;
    int y;
    int index;
} MonitorPos;

static GType
cinnamon_bg_monitors_model_get_item_type (GListModel *model)
{
    return CINNAMON_TYPE_BG_MONITOR_INFO;
}

static guint
cinnamon_bg_monitors_model_get_n_items (GListModel *model)
{
    CinnamonBgMonitors *self = CINNAMON_BG_MONITORS (model);

    return g_list_model_get_n_items (G_LIST_MODEL (self->monitors));
}

static gpointer
cinnamon_bg_monitors_model_get_item (GListModel *model, guint position)
{
    CinnamonBgMonitors *self = CINNAMON_BG_MONITORS (model);

    return g_list_model_get_item (G_LIST_MODEL (self->monitors), position);
}

static void
cinnamon_bg_monitors_model_init (GListModelInterface *iface)
{
    iface->get_item_type = cinnamon_bg_monitors_model_get_item_type;
    iface->get_n_items = cinnamon_bg_monitors_model_get_n_items;
    iface->get_item = cinnamon_bg_monitors_model_get_item;
}

G_DEFINE_FINAL_TYPE_WITH_CODE (CinnamonBgMonitors, cinnamon_bg_monitors, G_TYPE_OBJECT,
                               G_IMPLEMENT_INTERFACE (G_TYPE_LIST_MODEL, cinnamon_bg_monitors_model_init))

enum {
    SIG_CHANGED,
    N_SIGS
};
static guint sigs[N_SIGS];

/* Left-to-right, top-to-bottom. The model is presented in this order because
 * it is the order consumers want: it numbers monitors the way a person reads
 * them, and it makes "neighbour" in cinnamon_bg_list_resolve() mean the
 * physically adjacent monitor. The window manager's own order (primary first,
 * then by connector) carries no spatial meaning -- what needs to survive from
 * it is the logical index, and that travels on each
 * #CinnamonBgMonitorInfo:index rather than in the model's ordering. */
static int
compare_by_position (gconstpointer a, gconstpointer b)
{
    CinnamonBgMonitorInfo *ia = *(CinnamonBgMonitorInfo **) a;
    CinnamonBgMonitorInfo *ib = *(CinnamonBgMonitorInfo **) b;

    if (ia->x != ib->x)
        return ia->x - ib->x;

    return ia->y - ib->y;
}

static void
on_get_current_state (GObject *source, GAsyncResult *res, gpointer user_data)
{
    g_autoptr(CinnamonBgMonitors) self = user_data;   /* ref taken at call site */
    g_autoptr(GError) e = NULL;
    g_autoptr(GVariant) ret = g_dbus_proxy_call_finish (G_DBUS_PROXY (source), res, &e);

    if (!ret) {
        if (!g_error_matches (e, G_IO_ERROR, G_IO_ERROR_CANCELLED))
            g_warning ("DisplayConfig GetCurrentState failed: %s", e->message);
        return;
    }

    g_autoptr(GVariant) monitors = g_variant_get_child_value (ret, 1);
    g_autoptr(GVariant) logical = g_variant_get_child_value (ret, 2);

    /* Pass 1: connector -> position/index, from the logical monitors. The
       logical-monitors array is in muffin's canonical order (primary-first,
       then by connector), so its iteration position is the stable logical index
       — consistent across X11/Wayland even when connector names differ. The
       other tuple members are unpacked only because they are positional. */
    g_autoptr(GHashTable) pos = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
    GVariantIter li;
    gint lx, ly;
    gdouble lscale;
    guint transform;
    gboolean primary;
    GVariant *specs;
    int lindex = 0;

    g_variant_iter_init (&li, logical);
    while (g_variant_iter_next (&li, "(iidub@a(ssss)@a{sv})",
                               &lx, &ly, &lscale, &transform, &primary, &specs, NULL)) {
        GVariantIter si;
        const char *conn, *vendor, *product, *serial;

        g_variant_iter_init (&si, specs);
        while (g_variant_iter_next (&si, "(&s&s&s&s)", &conn, &vendor, &product, &serial)) {
            MonitorPos *mp = g_new (MonitorPos, 1);

            mp->x = lx;
            mp->y = ly;
            mp->index = lindex;
            g_hash_table_insert (pos, g_strdup (conn), mp);
        }
        g_variant_unref (specs);
        lindex++;
    }

    /* Pass 2: monitors -> identity. Collected and applied in one splice so the
       rebuild is a single items-changed — no half-built model states. */
    g_autoptr(GPtrArray) infos = g_ptr_array_new_with_free_func (g_object_unref);
    GVariantIter mi;
    GVariant *spec, *modes, *mprops;

    g_variant_iter_init (&mi, monitors);
    while (g_variant_iter_next (&mi, "(@(ssss)@a(siiddada{sv})@a{sv})", &spec, &modes, &mprops)) {
        const char *conn, *vendor, *product, *serial;
        const char *display_name = NULL;
        MonitorPos *mp;

        g_variant_get (spec, "(&s&s&s&s)", &conn, &vendor, &product, &serial);
        g_variant_lookup (mprops, "display-name", "&s", &display_name);

        mp = g_hash_table_lookup (pos, conn);
        g_ptr_array_add (infos, info_new (conn, product, display_name,
                                          mp ? mp->x : 0, mp ? mp->y : 0,
                                          mp ? mp->index : -1));

        g_variant_unref (spec);
        g_variant_unref (modes);
        g_variant_unref (mprops);
    }

    g_ptr_array_sort (infos, compare_by_position);

    g_list_store_splice (self->monitors, 0,
                         g_list_model_get_n_items (G_LIST_MODEL (self->monitors)),
                         infos->pdata, infos->len);

    g_signal_emit (self, sigs[SIG_CHANGED], 0);
}

/* Query DisplayConfig ASYNCHRONOUSLY. A synchronous call blocks the caller's
   main loop for up to the D-Bus timeout, and during login (many callers, muffin
   still initialising) that serialised into multi-second stalls. We fire and
   forget; the store repopulates and "changed" emits when the reply lands. */
static void
reload (CinnamonBgMonitors *self)
{
    if (!self->proxy)
        return;

    /* Don't call (and risk a long wait) while DisplayConfig isn't on the bus;
       notify::g-name-owner retries once it appears. */
    g_autofree char *owner = g_dbus_proxy_get_name_owner (self->proxy);
    if (owner == NULL)
        return;

    g_cancellable_cancel (self->cancellable);
    g_clear_object (&self->cancellable);
    self->cancellable = g_cancellable_new ();

    g_dbus_proxy_call (self->proxy, "GetCurrentState", NULL,
                       G_DBUS_CALL_FLAGS_NO_AUTO_START, -1, self->cancellable,
                       on_get_current_state, g_object_ref (self));
}

static void
on_g_signal (GDBusProxy *proxy, const char *sender, const char *signal,
             GVariant *params, CinnamonBgMonitors *self)
{
    if (g_strcmp0 (signal, "MonitorsChanged") == 0)
        reload (self);
}

/* DisplayConfig may not be on the bus yet when we construct (e.g. a service
   started early at login). GetCurrentState then returns nothing, and no
   MonitorsChanged fires for monitors that were already present. Reload once the
   name owner appears so we recover instead of staying permanently empty. */
static void
on_name_owner_changed (GObject *proxy, GParamSpec *pspec, gpointer user_data)
{
    CinnamonBgMonitors *self = user_data;
    g_autofree char *owner = g_dbus_proxy_get_name_owner (G_DBUS_PROXY (proxy));

    if (owner != NULL)
        reload (self);
}

/* In constructed rather than cinnamon_bg_monitors_new() so a Monitors built
   with g_object_new — the path bindings can take — is fully set up too. */
static void
cinnamon_bg_monitors_constructed (GObject *o)
{
    CinnamonBgMonitors *self = CINNAMON_BG_MONITORS (o);
    g_autoptr(GError) e = NULL;

    G_OBJECT_CLASS (cinnamon_bg_monitors_parent_class)->constructed (o);

    self->proxy = g_dbus_proxy_new_for_bus_sync (G_BUS_TYPE_SESSION,
                                                 G_DBUS_PROXY_FLAGS_DO_NOT_LOAD_PROPERTIES |
                                                 G_DBUS_PROXY_FLAGS_DO_NOT_AUTO_START, NULL,
                                                 "org.cinnamon.Muffin.DisplayConfig",
                                                 "/org/cinnamon/Muffin/DisplayConfig",
                                                 "org.cinnamon.Muffin.DisplayConfig", NULL, &e);
    if (self->proxy) {
        g_signal_connect (self->proxy, "g-signal", G_CALLBACK (on_g_signal), self);
        g_signal_connect (self->proxy, "notify::g-name-owner",
                          G_CALLBACK (on_name_owner_changed), self);
        reload (self);
    } else {
        g_warning ("Could not reach Muffin.DisplayConfig: %s", e->message);
    }
}

static void
cinnamon_bg_monitors_finalize (GObject *o)
{
    CinnamonBgMonitors *self = CINNAMON_BG_MONITORS (o);

    g_cancellable_cancel (self->cancellable);
    g_clear_object (&self->cancellable);
    g_clear_object (&self->proxy);
    g_clear_object (&self->monitors);

    G_OBJECT_CLASS (cinnamon_bg_monitors_parent_class)->finalize (o);
}

static void
cinnamon_bg_monitors_class_init (CinnamonBgMonitorsClass *klass)
{
    G_OBJECT_CLASS (klass)->constructed = cinnamon_bg_monitors_constructed;
    G_OBJECT_CLASS (klass)->finalize = cinnamon_bg_monitors_finalize;

    /**
     * CinnamonBgMonitors::changed:
     * @self: the #CinnamonBgMonitors
     *
     * Emitted when the monitor layout has been reloaded.
     *
     * This fires for the initial asynchronous load, for hotplugs, and when the
     * window manager appears on the bus. Because construction is asynchronous,
     * this is the only reliable point at which to read the model — a newly
     * constructed object is still empty.
     *
     * The list is rebuilt, so #CinnamonBgMonitorInfo objects from a previous
     * emission are stale.
     */
    sigs[SIG_CHANGED] = g_signal_new ("changed", G_TYPE_FROM_CLASS (klass),
                                      G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL,
                                      G_TYPE_NONE, 0);
}

static void
on_store_items_changed (GListModel *store, guint position, guint removed,
                        guint added, CinnamonBgMonitors *self)
{
    g_list_model_items_changed (G_LIST_MODEL (self), position, removed, added);
}

static void
cinnamon_bg_monitors_init (CinnamonBgMonitors *self)
{
    self->monitors = g_list_store_new (CINNAMON_TYPE_BG_MONITOR_INFO);

    g_signal_connect (self->monitors, "items-changed",
                      G_CALLBACK (on_store_items_changed), self);
}

/**
 * cinnamon_bg_monitors_new:
 *
 * Creates a monitor list and starts loading it from the window manager.
 *
 * Loading is asynchronous, so the returned object is empty. Connect to
 * #CinnamonBgMonitors::changed and read the model from there.
 *
 * Returns: (transfer full): a new #CinnamonBgMonitors
 */
CinnamonBgMonitors *
cinnamon_bg_monitors_new (void)
{
    return g_object_new (CINNAMON_TYPE_BG_MONITORS, NULL);
}

/**
 * cinnamon_bg_monitors_get_default:
 *
 * Gets the process-wide monitor list, creating it on the first call.
 *
 * The layout is the same for everyone in a process, so components that only
 * need to read it should share one object rather than each opening a proxy of
 * their own. #CinnamonBgList uses this, so a component that already has a list
 * gets it for free from cinnamon_bg_list_get_monitors().
 *
 * The instance is dropped once the last reference goes, and a later call
 * builds a fresh one.
 *
 * Returns: (transfer full): the shared #CinnamonBgMonitors
 */
CinnamonBgMonitors *
cinnamon_bg_monitors_get_default (void)
{
    static CinnamonBgMonitors *singleton = NULL;

    if (singleton)
        return g_object_ref (singleton);

    singleton = cinnamon_bg_monitors_new ();
    g_object_add_weak_pointer (G_OBJECT (singleton), (gpointer *) &singleton);

    return singleton;
}
