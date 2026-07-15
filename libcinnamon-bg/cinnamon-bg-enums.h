#pragma once

/**
 * SECTION:cinnamon-bg-enums
 * @title: Enumerations
 * @short_description: Value types used across the background model
 *
 * These enumerations describe how a background behaves (#CinnamonBgMode), how
 * an image fills its monitor (#CinnamonBgPlacement), and how the backdrop
 * colours are drawn (#CinnamonBgShading).
 */

/**
 * CinnamonBgMode:
 * @CINNAMON_BG_MODE_INDEPENDENT: Each monitor is matched to its own entry, so
 *   monitors can show different backgrounds.
 * @CINNAMON_BG_MODE_MIRROR: The representative entry (`list[0]`) is shown on
 *   every monitor.
 * @CINNAMON_BG_MODE_SPANNED: The representative entry (`list[0]`), painted as
 *   one image stretched across the union of all monitors.
 *
 * How the background behaves. This mirrors the `background-mode` GSettings key
 * one-for-one.
 *
 * Only %CINNAMON_BG_MODE_INDEPENDENT changes how cinnamon_bg_list_resolve()
 * matches monitors to entries. Mirror and spanned resolve identically — both
 * fan `list[0]` out to every monitor — and differ only in how the renderer
 * paints the result.
 */
typedef enum {
    CINNAMON_BG_MODE_INDEPENDENT,
    CINNAMON_BG_MODE_MIRROR,
    CINNAMON_BG_MODE_SPANNED
} CinnamonBgMode;

/**
 * CinnamonBgPlacement:
 * @CINNAMON_BG_PLACEMENT_NONE: No picture; only the colour or gradient is
 *   painted.
 * @CINNAMON_BG_PLACEMENT_WALLPAPER: Tile the image at its native size.
 * @CINNAMON_BG_PLACEMENT_CENTERED: Centre the image at its native size,
 *   showing the backdrop around it.
 * @CINNAMON_BG_PLACEMENT_SCALED: Scale the image to fit entirely within the
 *   monitor, preserving its aspect ratio (letterboxed by the backdrop).
 * @CINNAMON_BG_PLACEMENT_STRETCHED: Stretch the image to fill the monitor,
 *   ignoring its aspect ratio.
 * @CINNAMON_BG_PLACEMENT_ZOOM: Scale the image to cover the monitor,
 *   preserving its aspect ratio and cropping the overflow.
 *
 * How an image is fitted to the monitor it is painted on.
 *
 * The placement applies to the picture only. The colour fields are always
 * painted underneath as a backdrop, which is what shows through for
 * placements that do not cover the whole monitor.
 *
 * There is deliberately no "spanned" placement: spanning one image across the
 * whole desktop is an arrangement of the desktop rather than a way of fitting
 * an image to one monitor, so it is %CINNAMON_BG_MODE_SPANNED instead.
 */
typedef enum {
    CINNAMON_BG_PLACEMENT_NONE,
    CINNAMON_BG_PLACEMENT_WALLPAPER,
    CINNAMON_BG_PLACEMENT_CENTERED,
    CINNAMON_BG_PLACEMENT_SCALED,
    CINNAMON_BG_PLACEMENT_STRETCHED,
    CINNAMON_BG_PLACEMENT_ZOOM
} CinnamonBgPlacement;

/**
 * CinnamonBgShading:
 * @CINNAMON_BG_SHADING_SOLID: Fill with the primary colour alone.
 * @CINNAMON_BG_SHADING_HORIZONTAL: Blend from the primary colour on the left
 *   to the secondary colour on the right.
 * @CINNAMON_BG_SHADING_VERTICAL: Blend from the primary colour at the top to
 *   the secondary colour at the bottom.
 *
 * How an entry's colour backdrop is drawn.
 *
 * The secondary colour is only used by the gradient values.
 */
typedef enum {
    CINNAMON_BG_SHADING_SOLID,
    CINNAMON_BG_SHADING_HORIZONTAL,
    CINNAMON_BG_SHADING_VERTICAL
} CinnamonBgShading;

