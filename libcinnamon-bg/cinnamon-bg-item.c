#include "cinnamon-bg-item-private.h"
#include "cinnamon-bg-enum-types.h"

/**
 * SECTION:cinnamon-bg-item
 * @title: CinnamonBgItem
 * @short_description: One monitor's background configuration
 * @see_also: #CinnamonBgList
 *
 * A #CinnamonBgItem is a single entry of the `picture-uri-list` GSettings key:
 * everything needed to paint one monitor, plus enough identity to recognise
 * which monitor it belongs to across sessions.
 *
 * An item carries three groups of fields:
 *
 * - Identity: #CinnamonBgItem:connector and #CinnamonBgItem:index locate the
 *   monitor.
 * - Appearance: #CinnamonBgItem:picture-uri and #CinnamonBgItem:picture-options
 *   describe the picture, while #CinnamonBgItem:color-shading-type,
 *   #CinnamonBgItem:primary-color and #CinnamonBgItem:secondary-color describe
 *   the colour backdrop painted underneath it.
 * - Slideshow: #CinnamonBgItem:slideshow and #CinnamonBgItem:slideshow-source
 *   say whether the daemon rotates this monitor's picture, and from where.
 *
 * The colour fields always apply: they are the backdrop that shows around a
 * picture whose placement does not cover the whole monitor, and they are the
 * whole background when there is no picture at all — see
 * cinnamon_bg_item_has_picture().
 *
 * Items are normally obtained from a #CinnamonBgList rather than constructed
 * directly: cinnamon_bg_list_resolve() hands out the item each connected
 * monitor should use, and cinnamon_bg_list_get_items() exposes the stored
 * entries for editing. Mutating an item from either of those does not persist
 * on its own; the owning list must be saved.
 */

struct _CinnamonBgItem {
    GObject parent_instance;
    char *connector;
    char *picture_uri;
    char *primary_color;
    char *secondary_color;
    char *slideshow_source;
    CinnamonBgPlacement picture_options;
    CinnamonBgShading color_shading_type;
    gboolean slideshow;
    int index;
};

G_DEFINE_FINAL_TYPE (CinnamonBgItem, cinnamon_bg_item, G_TYPE_OBJECT)

enum {
    PROP_0,
    PROP_CONNECTOR,
    PROP_PICTURE_URI,
    PROP_PICTURE_OPTIONS,
    PROP_COLOR_SHADING_TYPE,
    PROP_PRIMARY_COLOR,
    PROP_SECONDARY_COLOR,
    PROP_SLIDESHOW_SOURCE,
    PROP_SLIDESHOW,
    PROP_INDEX,
    N_PROPS
};
static GParamSpec *props[N_PROPS];

static CinnamonBgPlacement
placement_from_nick (const char *nick)
{
    if (g_strcmp0 (nick, "none") == 0)
        return CINNAMON_BG_PLACEMENT_NONE;
    if (g_strcmp0 (nick, "wallpaper") == 0)
        return CINNAMON_BG_PLACEMENT_WALLPAPER;
    if (g_strcmp0 (nick, "centered") == 0)
        return CINNAMON_BG_PLACEMENT_CENTERED;
    if (g_strcmp0 (nick, "scaled") == 0)
        return CINNAMON_BG_PLACEMENT_SCALED;
    if (g_strcmp0 (nick, "stretched") == 0)
        return CINNAMON_BG_PLACEMENT_STRETCHED;

    /* "spanned" is a legacy flat-key value; it becomes CINNAMON_BG_MODE_SPANNED
       during migration (see load_single) and zooms on each monitor otherwise. */
    return CINNAMON_BG_PLACEMENT_ZOOM;
}

static const char *
placement_to_nick (CinnamonBgPlacement p)
{
    switch (p) {
    case CINNAMON_BG_PLACEMENT_NONE:
        return "none";
    case CINNAMON_BG_PLACEMENT_WALLPAPER:
        return "wallpaper";
    case CINNAMON_BG_PLACEMENT_CENTERED:
        return "centered";
    case CINNAMON_BG_PLACEMENT_SCALED:
        return "scaled";
    case CINNAMON_BG_PLACEMENT_STRETCHED:
        return "stretched";
    default:
        return "zoom";
    }
}

static CinnamonBgShading
shading_from_nick (const char *nick)
{
    if (g_strcmp0 (nick, "horizontal") == 0)
        return CINNAMON_BG_SHADING_HORIZONTAL;
    if (g_strcmp0 (nick, "vertical") == 0)
        return CINNAMON_BG_SHADING_VERTICAL;

    return CINNAMON_BG_SHADING_SOLID;
}

static const char *
shading_to_nick (CinnamonBgShading s)
{
    switch (s) {
    case CINNAMON_BG_SHADING_HORIZONTAL:
        return "horizontal";
    case CINNAMON_BG_SHADING_VERTICAL:
        return "vertical";
    default:
        return "solid";
    }
}

static void
cinnamon_bg_item_finalize (GObject *object)
{
    CinnamonBgItem *self = CINNAMON_BG_ITEM (object);

    g_free (self->connector);
    g_free (self->picture_uri);
    g_free (self->primary_color);
    g_free (self->secondary_color);
    g_free (self->slideshow_source);

    G_OBJECT_CLASS (cinnamon_bg_item_parent_class)->finalize (object);
}

static void
cinnamon_bg_item_get_property (GObject *o, guint id, GValue *v, GParamSpec *p)
{
    CinnamonBgItem *self = CINNAMON_BG_ITEM (o);

    switch (id) {
    case PROP_CONNECTOR:
        g_value_set_string (v, self->connector);
        break;
    case PROP_PICTURE_URI:
        g_value_set_string (v, self->picture_uri);
        break;
    case PROP_PICTURE_OPTIONS:
        g_value_set_enum (v, self->picture_options);
        break;
    case PROP_COLOR_SHADING_TYPE:
        g_value_set_enum (v, self->color_shading_type);
        break;
    case PROP_PRIMARY_COLOR:
        g_value_set_string (v, self->primary_color);
        break;
    case PROP_SECONDARY_COLOR:
        g_value_set_string (v, self->secondary_color);
        break;
    case PROP_SLIDESHOW_SOURCE:
        g_value_set_string (v, self->slideshow_source);
        break;
    case PROP_SLIDESHOW:
        g_value_set_boolean (v, self->slideshow);
        break;
    case PROP_INDEX:
        g_value_set_int (v, self->index);
        break;
    default:
        G_OBJECT_WARN_INVALID_PROPERTY_ID (o, id, p);
    }
}

static void
cinnamon_bg_item_set_property (GObject *o, guint id, const GValue *v, GParamSpec *p)
{
    CinnamonBgItem *self = CINNAMON_BG_ITEM (o);

    switch (id) {
    case PROP_CONNECTOR:
        g_free (self->connector);
        self->connector = g_value_dup_string (v);
        break;
    case PROP_PICTURE_URI:
        g_free (self->picture_uri);
        self->picture_uri = g_value_dup_string (v);
        break;
    case PROP_PICTURE_OPTIONS:
        self->picture_options = g_value_get_enum (v);
        break;
    case PROP_COLOR_SHADING_TYPE:
        self->color_shading_type = g_value_get_enum (v);
        break;
    case PROP_PRIMARY_COLOR:
        g_free (self->primary_color);
        self->primary_color = g_value_dup_string (v);
        break;
    case PROP_SECONDARY_COLOR:
        g_free (self->secondary_color);
        self->secondary_color = g_value_dup_string (v);
        break;
    case PROP_SLIDESHOW_SOURCE:
        g_free (self->slideshow_source);
        self->slideshow_source = g_value_dup_string (v);
        break;
    case PROP_SLIDESHOW:
        self->slideshow = g_value_get_boolean (v);
        break;
    case PROP_INDEX:
        self->index = g_value_get_int (v);
        break;
    default:
        G_OBJECT_WARN_INVALID_PROPERTY_ID (o, id, p);
    }
}

/**
 * CinnamonBgItem:connector:
 *
 * The connector of the monitor this entry configures, for example `eDP-1` or
 * `DP-3`. This is the primary key cinnamon_bg_list_resolve() matches on.
 *
 * Empty on an entry that is not tied to a particular monitor, such as the
 * representative entry used by %CINNAMON_BG_MODE_MIRROR and %CINNAMON_BG_MODE_SPANNED.
 */

/**
 * CinnamonBgItem:index:
 *
 * The logical-monitor index this entry was last seen at, or -1 if unknown.
 *
 * Connector names are not stable across X11 and Wayland sessions (some drivers
 * rename them), so the index is stored as a fallback: cinnamon_bg_list_resolve()
 * falls back to it when no connector matches, which keeps a per-monitor layout
 * attached to the right screens across a session type change.
 */

/**
 * CinnamonBgItem:picture-uri:
 *
 * The URI of the picture to paint, or the empty string for none.
 *
 * Only local `file://` URIs are supported. On a slideshow monitor this is
 * whichever image is currently showing: the daemon rewrites it on every
 * rotation, so treat it as the current value rather than a user choice.
 */

/**
 * CinnamonBgItem:picture-options:
 *
 * How #CinnamonBgItem:picture-uri is fitted to the monitor.
 *
 * %CINNAMON_BG_PLACEMENT_NONE means this entry paints no picture at all — only
 * its colour backdrop. The placement is meaningful even while
 * #CinnamonBgItem:picture-uri is empty (a slideshow monitor that the daemon has
 * not assigned an image to yet still has a placement), so it is preserved
 * independently of the picture.
 */

/**
 * CinnamonBgItem:color-shading-type:
 *
 * How the colour backdrop is drawn: a solid #CinnamonBgItem:primary-color, or a
 * gradient between it and #CinnamonBgItem:secondary-color.
 */

/**
 * CinnamonBgItem:primary-color:
 *
 * The backdrop colour, as a parseable colour string such as `#000000`.
 *
 * Always painted, underneath any picture — this is what shows around a
 * centered or scaled image, and the whole background when
 * #CinnamonBgItem:picture-options is %CINNAMON_BG_PLACEMENT_NONE.
 */

/**
 * CinnamonBgItem:secondary-color:
 *
 * The second colour of the gradient, as a parseable colour string.
 *
 * Only used when #CinnamonBgItem:color-shading-type is a gradient.
 */

/**
 * CinnamonBgItem:slideshow:
 *
 * Whether the slideshow daemon rotates this monitor's picture.
 *
 * This is per-monitor: one monitor can run a slideshow while another shows a
 * static image or a colour. The rotation interval and ordering are global
 * settings, not per-entry.
 */

/**
 * CinnamonBgItem:slideshow-source:
 *
 * Where a slideshow draws its images from, as a `type://path` string — either
 * `directory://` for a folder of images or `xml://` for a wallpaper collection.
 *
 * Remembered even while #CinnamonBgItem:slideshow is %FALSE, so turning the
 * slideshow back on resumes from the same source.
 */

static void
cinnamon_bg_item_class_init (CinnamonBgItemClass *klass)
{
    GObjectClass *oc = G_OBJECT_CLASS (klass);

    oc->finalize = cinnamon_bg_item_finalize;
    oc->get_property = cinnamon_bg_item_get_property;
    oc->set_property = cinnamon_bg_item_set_property;

    props[PROP_CONNECTOR] =
        g_param_spec_string ("connector",
                             "Connector",
                             "Connector of the monitor this entry configures, e.g. eDP-1",
                             "",
                             G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);

    props[PROP_PICTURE_URI] =
        g_param_spec_string ("picture-uri",
                             "Picture URI",
                             "URI of the picture to paint, or empty for none",
                             "",
                             G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);

    props[PROP_PRIMARY_COLOR] =
        g_param_spec_string ("primary-color",
                             "Primary color",
                             "The backdrop colour, painted under any picture",
                             "#000000",
                             G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);

    props[PROP_SECONDARY_COLOR] =
        g_param_spec_string ("secondary-color",
                             "Secondary color",
                             "The gradient's second colour; unused when shading is solid",
                             "#000000",
                             G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);

    props[PROP_SLIDESHOW_SOURCE] =
        g_param_spec_string ("slideshow-source",
                             "Slideshow source",
                             "Where a slideshow draws images from, as type://path",
                             "",
                             G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);

    props[PROP_SLIDESHOW] =
        g_param_spec_boolean ("slideshow",
                              "Slideshow",
                              "Whether the daemon rotates this monitor's picture",
                              FALSE,
                              G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);

    props[PROP_INDEX] =
        g_param_spec_int ("index",
                          "Index",
                          "Logical-monitor index, the cross-session fallback when no connector matches",
                          -1, G_MAXINT, -1,
                          G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);

    props[PROP_PICTURE_OPTIONS] =
        g_param_spec_enum ("picture-options",
                           "Picture options",
                           "How the picture is fitted to the monitor",
                           CINNAMON_TYPE_BG_PLACEMENT,
                           CINNAMON_BG_PLACEMENT_ZOOM,
                           G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);

    props[PROP_COLOR_SHADING_TYPE] =
        g_param_spec_enum ("color-shading-type",
                           "Color shading type",
                           "How the colour backdrop is drawn",
                           CINNAMON_TYPE_BG_SHADING,
                           CINNAMON_BG_SHADING_SOLID,
                           G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);

    g_object_class_install_properties (oc, N_PROPS, props);
}

static void
cinnamon_bg_item_init (CinnamonBgItem *self)
{
    self->connector = g_strdup ("");
    self->picture_uri = g_strdup ("");
    self->primary_color = g_strdup ("#000000");
    self->secondary_color = g_strdup ("#000000");
    self->slideshow_source = g_strdup ("");
    self->picture_options = CINNAMON_BG_PLACEMENT_ZOOM;
    self->color_shading_type = CINNAMON_BG_SHADING_SOLID;
    self->slideshow = FALSE;
    self->index = -1;
}

/**
 * cinnamon_bg_item_new:
 *
 * Creates an item with default values: no picture,
 * %CINNAMON_BG_PLACEMENT_ZOOM, a solid black backdrop, no slideshow, and no
 * monitor identity.
 *
 * A blank item is rarely what you want on its own. Entries are normally seeded
 * from what a monitor is already displaying — see cinnamon_bg_list_resolve() —
 * so that materialising an entry for a monitor does not change its appearance.
 *
 * Returns: (transfer full): a new #CinnamonBgItem
 */
CinnamonBgItem *
cinnamon_bg_item_new (void)
{
    return g_object_new (CINNAMON_TYPE_BG_ITEM, NULL);
}

static char *
lookup_str (GVariant *e, const char *key, const char *dflt)
{
    g_autoptr(GVariant) v = g_variant_lookup_value (e, key, G_VARIANT_TYPE_STRING);

    return v ? g_variant_dup_string (v, NULL) : g_strdup (dflt);
}

static gboolean
lookup_bool (GVariant *e, const char *key, gboolean dflt)
{
    g_autoptr(GVariant) v = g_variant_lookup_value (e, key, G_VARIANT_TYPE_BOOLEAN);

    return v ? g_variant_get_boolean (v) : dflt;
}

static int
lookup_int (GVariant *e, const char *key, int dflt)
{
    g_autoptr(GVariant) v = g_variant_lookup_value (e, key, G_VARIANT_TYPE_INT32);

    return v ? g_variant_get_int32 (v) : dflt;
}

/**
 * cinnamon_bg_item_new_from_variant:
 * @entry: an `a{sv}` vardict, one element of the `picture-uri-list` key
 *
 * Deserialises one stored entry.
 *
 * Every field is optional: anything absent falls back to its default, so a
 * partial or older entry still loads. This is the counterpart of
 * cinnamon_bg_item_to_variant(), and is normally called for you by
 * cinnamon_bg_list_load().
 *
 * Returns: (transfer full): a new #CinnamonBgItem
 */
CinnamonBgItem *
cinnamon_bg_item_new_from_variant (GVariant *entry)
{
    CinnamonBgItem *self = cinnamon_bg_item_new ();

    g_free (self->connector);
    self->connector = lookup_str (entry, "connector", "");
    g_free (self->picture_uri);
    self->picture_uri = lookup_str (entry, "picture-uri", "");
    g_free (self->primary_color);
    self->primary_color = lookup_str (entry, "primary-color", "#000000");
    g_free (self->secondary_color);
    self->secondary_color = lookup_str (entry, "secondary-color", "#000000");
    g_free (self->slideshow_source);
    self->slideshow_source = lookup_str (entry, "slideshow-source", "");
    self->slideshow = lookup_bool (entry, "slideshow", FALSE);
    self->index = lookup_int (entry, "index", -1);

    g_autofree char *po = lookup_str (entry, "picture-options", "zoom");
    self->picture_options = placement_from_nick (po);

    g_autofree char *cs = lookup_str (entry, "color-shading-type", "solid");
    self->color_shading_type = shading_from_nick (cs);

    return self;
}

static void
add_str (GVariantBuilder *b, const char *key, const char *val)
{
    if (val && val[0] != '\0')
        g_variant_builder_add (b, "{sv}", key, g_variant_new_string (val));
}

static void
add_bool_if_true (GVariantBuilder *b, const char *key, gboolean val)
{
    if (val)
        g_variant_builder_add (b, "{sv}", key, g_variant_new_boolean (TRUE));
}

static void
add_int_if_nonneg (GVariantBuilder *b, const char *key, int val)
{
    if (val >= 0)
        g_variant_builder_add (b, "{sv}", key, g_variant_new_int32 (val));
}

/**
 * cinnamon_bg_item_to_variant:
 * @self: a #CinnamonBgItem
 *
 * Serialises the item into one `a{sv}` element of the `picture-uri-list` key.
 *
 * Empty and default fields are omitted to keep stored entries small, so the
 * result is not a complete dump of the item — it is exactly what
 * cinnamon_bg_item_new_from_variant() needs to reconstruct it. Notably, a
 * colour entry (placement %CINNAMON_BG_PLACEMENT_NONE) omits the picture and
 * slideshow fields entirely.
 *
 * Returns: (transfer floating): a floating `a{sv}` #GVariant
 */
GVariant *
cinnamon_bg_item_to_variant (CinnamonBgItem *self)
{
    GVariantBuilder b;

    g_variant_builder_init (&b, G_VARIANT_TYPE ("a{sv}"));
    add_str (&b, "connector", self->connector);
    /* The logical-monitor index is written for every entry (colour or picture):
       it's the cross-session-stable fallback when connector names differ. */
    add_int_if_nonneg (&b, "index", self->index);

    if (self->picture_options == CINNAMON_BG_PLACEMENT_NONE) {
        /* A colour/gradient monitor shows no picture, so omit picture-uri and
           slideshow-source; 'none' is the marker that this is a colour item. */
        add_str (&b, "picture-options", placement_to_nick (self->picture_options));
    } else {
        /* The placement is meaningful even before a picture is assigned (a
           slideshow monitor has a placement but a rotating, sometimes-empty
           picture-uri), so always record it here; 'none' above is the only
           case that drops it. add_str() omits picture-uri/slideshow-source
           on its own when they're empty. */
        add_str (&b, "picture-uri", self->picture_uri);
        add_str (&b, "picture-options", placement_to_nick (self->picture_options));
        add_str (&b, "slideshow-source", self->slideshow_source);
        add_bool_if_true (&b, "slideshow", self->slideshow);
    }

    add_str (&b, "color-shading-type", shading_to_nick (self->color_shading_type));
    add_str (&b, "primary-color", self->primary_color);
    add_str (&b, "secondary-color", self->secondary_color);

    return g_variant_builder_end (&b);
}

/**
 * cinnamon_bg_item_has_picture:
 * @self: a #CinnamonBgItem
 *
 * Whether this item has a picture to paint over its colour backdrop.
 *
 * Derived rather than stored: an item has a picture when its
 * #CinnamonBgItem:picture-options is something other than
 * %CINNAMON_BG_PLACEMENT_NONE *and* its #CinnamonBgItem:picture-uri is set.
 *
 * The picture-uri half of that matters for slideshows: an entry the daemon has
 * not assigned an image to yet reports %FALSE, so a renderer paints its colour
 * in the meantime rather than nothing.
 *
 * This says only whether there is *also* a picture. The colour fields apply
 * either way — they are the backdrop a picture is drawn over — so a caller
 * always honours #CinnamonBgItem:color-shading-type and the colours regardless
 * of what this returns.
 *
 * Returns: %TRUE if @self has a picture to paint
 */
gboolean
cinnamon_bg_item_has_picture (CinnamonBgItem *self)
{
    return self->picture_options != CINNAMON_BG_PLACEMENT_NONE &&
           self->picture_uri && self->picture_uri[0] != '\0';
}

/**
 * cinnamon_bg_item_get_connector:
 * @self: a #CinnamonBgItem
 *
 * Gets #CinnamonBgItem:connector.
 *
 * Returns: (transfer none): the monitor connector, or `""` if this entry is
 *   not tied to a particular monitor. Owned by @self.
 */
const char *
cinnamon_bg_item_get_connector (CinnamonBgItem *self)
{
    return self->connector;
}

/**
 * cinnamon_bg_item_get_picture_uri:
 * @self: a #CinnamonBgItem
 *
 * Gets #CinnamonBgItem:picture-uri.
 *
 * Returns: (transfer none): the picture URI, or `""` for none. Owned by @self.
 */
const char *
cinnamon_bg_item_get_picture_uri (CinnamonBgItem *self)
{
    return self->picture_uri;
}

/**
 * cinnamon_bg_item_get_picture_options:
 * @self: a #CinnamonBgItem
 *
 * Gets #CinnamonBgItem:picture-options.
 *
 * Returns: how the picture is fitted to the monitor, or
 *   %CINNAMON_BG_PLACEMENT_NONE if this entry paints no picture
 */
CinnamonBgPlacement
cinnamon_bg_item_get_picture_options (CinnamonBgItem *self)
{
    return self->picture_options;
}

/**
 * cinnamon_bg_item_get_color_shading_type:
 * @self: a #CinnamonBgItem
 *
 * Gets #CinnamonBgItem:color-shading-type.
 *
 * Returns: how the colour backdrop is drawn
 */
CinnamonBgShading
cinnamon_bg_item_get_color_shading_type (CinnamonBgItem *self)
{
    return self->color_shading_type;
}

/**
 * cinnamon_bg_item_get_primary_color:
 * @self: a #CinnamonBgItem
 *
 * Gets #CinnamonBgItem:primary-color.
 *
 * Returns: (transfer none): the backdrop colour string. Owned by @self.
 */
const char *
cinnamon_bg_item_get_primary_color (CinnamonBgItem *self)
{
    return self->primary_color;
}

/**
 * cinnamon_bg_item_get_secondary_color:
 * @self: a #CinnamonBgItem
 *
 * Gets #CinnamonBgItem:secondary-color, the second colour of a gradient.
 *
 * Returns: (transfer none): the gradient's second colour string. Owned by
 *   @self.
 */
const char *
cinnamon_bg_item_get_secondary_color (CinnamonBgItem *self)
{
    return self->secondary_color;
}

/**
 * cinnamon_bg_item_get_slideshow_source:
 * @self: a #CinnamonBgItem
 *
 * Gets #CinnamonBgItem:slideshow-source.
 *
 * Set independently of cinnamon_bg_item_get_slideshow(), so a source can be
 * remembered while the slideshow is off.
 *
 * Returns: (transfer none): the `type://path` source, or `""` if none has been
 *   chosen. Owned by @self.
 */
const char *
cinnamon_bg_item_get_slideshow_source (CinnamonBgItem *self)
{
    return self->slideshow_source;
}

/**
 * cinnamon_bg_item_get_slideshow:
 * @self: a #CinnamonBgItem
 *
 * Gets #CinnamonBgItem:slideshow.
 *
 * Returns: %TRUE if the daemon rotates this monitor's picture
 */
gboolean
cinnamon_bg_item_get_slideshow (CinnamonBgItem *self)
{
    return self->slideshow;
}

/**
 * cinnamon_bg_item_get_index:
 * @self: a #CinnamonBgItem
 *
 * Gets #CinnamonBgItem:index, the cross-session fallback used when no
 * connector matches.
 *
 * Returns: the logical-monitor index, or -1 if unknown
 */
int
cinnamon_bg_item_get_index (CinnamonBgItem *self)
{
    return self->index;
}
