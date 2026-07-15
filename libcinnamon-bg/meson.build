libcinnamon_bg_gir_sources = [
  'cinnamon-bg-item.c',
  'cinnamon-bg-list.c',
  'cinnamon-bg-monitors.c',
]

libcinnamon_bg_headers = [
  'cinnamon-bg-enums.h',
  'cinnamon-bg-item.h',
  'cinnamon-bg-list.h',
  'cinnamon-bg-monitor-info.h',
  'cinnamon-bg-monitors.h',
]

libcinnamon_bg_enums = gnome.mkenums_simple('cinnamon-bg-enum-types',
  sources: 'cinnamon-bg-enums.h')

cinnamon_bg_deps = [
  dependency('gio-2.0'),
  dependency('gobject-2.0'),
]

libcinnamon_bg = shared_library('cinnamon-bg',
  libcinnamon_bg_gir_sources + libcinnamon_bg_headers + libcinnamon_bg_enums,
  include_directories: rootInclude,
  dependencies: cinnamon_bg_deps,
  c_args: ['-DG_LOG_DOMAIN="CinnamonBg"'],
  install: true,
  version: '0.0.0',
)

libcinnamon_bg_dep = declare_dependency(
  link_with: libcinnamon_bg,
  include_directories: [rootInclude, include_directories('.')],
  dependencies: cinnamon_bg_deps,
)

gnome.generate_gir(libcinnamon_bg,
  sources: libcinnamon_bg_gir_sources + libcinnamon_bg_headers + libcinnamon_bg_enums,
  namespace: 'CinnamonBg',
  nsversion: '1.0',
  identifier_prefix: 'CinnamonBg',
  symbol_prefix: 'cinnamon_bg',
  includes: ['GObject-2.0', 'Gio-2.0'],
  install: true,
)

install_headers(libcinnamon_bg_headers,
  subdir: join_paths('cinnamon-desktop', 'cinnamon-bg'))

pkgconfig.generate(
  name: 'cinnamon-bg',
  description: 'Cinnamon desktop background model',
  version: meson.project_version(),
  requires: ['gio-2.0', 'gobject-2.0'],
  libraries: libcinnamon_bg,
  subdirs: join_paths('cinnamon-desktop', 'cinnamon-bg'),
  variables: ['exec_prefix=${prefix}'],
)

# Unit tests are opt-in (they exercise the installed gsettings schema, so run
# them on demand after installing, not during the normal build):
#   meson configure -Dtests=true && meson test
if get_option('tests')
  subdir('tests')
endif
