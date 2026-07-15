#include "cinnamon-bg-item-private.h"
#include <glib.h>

static void
test_image_roundtrip (void)
{
  GError *e = NULL;
  GVariant *v = g_variant_parse (G_VARIANT_TYPE ("a{sv}"),
    "{'connector': <'DP-1'>, 'picture-uri': <'file:///a.jpg'>, "
    "'picture-options': <'scaled'>, 'color-shading-type': <'solid'>, "
    "'primary-color': <'#112233'>}", NULL, NULL, &e);
  g_assert_no_error (e);

  CinnamonBgItem *it = cinnamon_bg_item_new_from_variant (v);
  g_assert_cmpstr (cinnamon_bg_item_get_connector (it), ==, "DP-1");
  g_assert_cmpstr (cinnamon_bg_item_get_picture_uri (it), ==, "file:///a.jpg");
  g_assert_cmpint (cinnamon_bg_item_get_picture_options (it), ==, CINNAMON_BG_PLACEMENT_SCALED);
  g_assert_true (cinnamon_bg_item_has_picture (it));

  GVariant *out = g_variant_ref_sink (cinnamon_bg_item_to_variant (it));
  g_assert_true (g_variant_is_of_type (out, G_VARIANT_TYPE ("a{sv}")));
  g_autoptr(GVariant) uri = g_variant_lookup_value (out, "picture-uri", G_VARIANT_TYPE_STRING);
  g_assert_cmpstr (g_variant_get_string (uri, NULL), ==, "file:///a.jpg");

  g_variant_unref (out);
  g_object_unref (it);
  g_variant_unref (v);
}

static void
test_gradient_colors (void)
{
  GVariant *v = g_variant_parse (G_VARIANT_TYPE ("a{sv}"),
    "{'connector': <'DP-2'>, 'color-shading-type': <'horizontal'>, "
    "'primary-color': <'#ff0000'>, 'secondary-color': <'#0000ff'>}", NULL, NULL, NULL);
  CinnamonBgItem *it = cinnamon_bg_item_new_from_variant (v);
  g_assert_cmpstr (cinnamon_bg_item_get_picture_uri (it), ==, "");
  g_assert_false (cinnamon_bg_item_has_picture (it));
  g_assert_cmpint (cinnamon_bg_item_get_color_shading_type (it), ==, CINNAMON_BG_SHADING_HORIZONTAL);
  g_assert_cmpstr (cinnamon_bg_item_get_primary_color (it), ==, "#ff0000");
  g_assert_cmpstr (cinnamon_bg_item_get_secondary_color (it), ==, "#0000ff");
  g_object_unref (it);
  g_variant_unref (v);
}

static void
test_slideshow_source_roundtrip (void)
{
  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_assert_cmpstr (cinnamon_bg_item_get_slideshow_source (a), ==, "");
  g_object_set (a, "slideshow-source", "directory:///home/me/Pictures", NULL);

  g_autoptr(GVariant) v = g_variant_ref_sink (cinnamon_bg_item_to_variant (a));
  g_autoptr(CinnamonBgItem) b = cinnamon_bg_item_new_from_variant (v);
  g_assert_cmpstr (cinnamon_bg_item_get_slideshow_source (b), ==,
                   "directory:///home/me/Pictures");
  g_object_unref (a);
}

static void
test_none_omits_picture (void)
{
  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a,
                "picture-uri", "file:///x.jpg",
                "slideshow-source", "directory:///d",
                "picture-options", CINNAMON_BG_PLACEMENT_NONE,
                NULL);

  g_assert_false (cinnamon_bg_item_has_picture (a));   /* uri set, but placement is none */

  g_autoptr(GVariant) v = g_variant_ref_sink (cinnamon_bg_item_to_variant (a));
  g_assert_null (g_variant_lookup_value (v, "picture-uri", NULL));
  g_assert_null (g_variant_lookup_value (v, "slideshow-source", NULL));
  g_autoptr(GVariant) po = g_variant_lookup_value (v, "picture-options", G_VARIANT_TYPE_STRING);
  g_assert_cmpstr (g_variant_get_string (po, NULL), ==, "none");

  g_object_unref (a);
}

static void
test_placement_survives_empty_uri (void)
{
  /* A slideshow monitor has a placement before the daemon assigns a picture;
     picture-options must persist even with an empty picture-uri. */
  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a,
                "picture-options", CINNAMON_BG_PLACEMENT_SCALED,
                "slideshow-source", "directory:///d",
                NULL);
  g_assert_cmpstr (cinnamon_bg_item_get_picture_uri (a), ==, "");

  g_autoptr(GVariant) v = g_variant_ref_sink (cinnamon_bg_item_to_variant (a));
  g_assert_null (g_variant_lookup_value (v, "picture-uri", NULL));
  g_autoptr(GVariant) po = g_variant_lookup_value (v, "picture-options", G_VARIANT_TYPE_STRING);
  g_assert_cmpstr (g_variant_get_string (po, NULL), ==, "scaled");
  g_autoptr(GVariant) src = g_variant_lookup_value (v, "slideshow-source", G_VARIANT_TYPE_STRING);
  g_assert_cmpstr (g_variant_get_string (src, NULL), ==, "directory:///d");

  g_object_unref (a);
}

static void
test_slideshow_roundtrip (void)
{
  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_assert_false (cinnamon_bg_item_get_slideshow (a));
  g_object_set (a,
                "picture-options", CINNAMON_BG_PLACEMENT_ZOOM,
                "slideshow-source", "directory:///d",
                "slideshow", TRUE,
                NULL);

  g_autoptr(GVariant) v = g_variant_ref_sink (cinnamon_bg_item_to_variant (a));
  g_autoptr(GVariant) sv = g_variant_lookup_value (v, "slideshow", G_VARIANT_TYPE_BOOLEAN);
  g_assert_nonnull (sv);
  g_assert_true (g_variant_get_boolean (sv));

  g_autoptr(CinnamonBgItem) b = cinnamon_bg_item_new_from_variant (v);
  g_assert_true (cinnamon_bg_item_get_slideshow (b));
  g_object_unref (a);
}

static void
test_slideshow_omitted_when_false (void)
{
  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_object_set (a, "picture-options", CINNAMON_BG_PLACEMENT_ZOOM,
                "picture-uri", "file:///x.jpg", NULL);   /* slideshow stays FALSE */

  g_autoptr(GVariant) v = g_variant_ref_sink (cinnamon_bg_item_to_variant (a));
  g_assert_null (g_variant_lookup_value (v, "slideshow", NULL));

  g_autoptr(CinnamonBgItem) b = cinnamon_bg_item_new_from_variant (v);
  g_assert_false (cinnamon_bg_item_get_slideshow (b));
  g_object_unref (a);
}

static void
test_index_roundtrip (void)
{
  CinnamonBgItem *a = cinnamon_bg_item_new ();
  g_assert_cmpint (cinnamon_bg_item_get_index (a), ==, -1);
  g_object_set (a, "index", 2, NULL);

  g_autoptr(GVariant) v = g_variant_ref_sink (cinnamon_bg_item_to_variant (a));
  g_autoptr(GVariant) iv = g_variant_lookup_value (v, "index", G_VARIANT_TYPE_INT32);
  g_assert_nonnull (iv);
  g_assert_cmpint (g_variant_get_int32 (iv), ==, 2);

  g_autoptr(CinnamonBgItem) b = cinnamon_bg_item_new_from_variant (v);
  g_assert_cmpint (cinnamon_bg_item_get_index (b), ==, 2);

  /* The default (-1, "unset") is omitted from the variant. */
  g_autoptr(CinnamonBgItem) c = cinnamon_bg_item_new ();
  g_autoptr(GVariant) cv = g_variant_ref_sink (cinnamon_bg_item_to_variant (c));
  g_assert_null (g_variant_lookup_value (cv, "index", NULL));

  g_object_unref (a);
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/item/image-roundtrip", test_image_roundtrip);
  g_test_add_func ("/item/gradient-colors", test_gradient_colors);
  g_test_add_func ("/item/slideshow-source", test_slideshow_source_roundtrip);
  g_test_add_func ("/item/none-omits-picture", test_none_omits_picture);
  g_test_add_func ("/item/placement-survives-empty-uri", test_placement_survives_empty_uri);
  g_test_add_func ("/item/slideshow-roundtrip", test_slideshow_roundtrip);
  g_test_add_func ("/item/slideshow-omitted-when-false", test_slideshow_omitted_when_false);
  g_test_add_func ("/item/index-roundtrip", test_index_roundtrip);
  return g_test_run ();
}
