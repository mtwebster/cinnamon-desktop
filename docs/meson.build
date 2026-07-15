subdir('xml')

gnome.gtkdoc('libcinnamon-bg',
    install: true,
    src_dir: [
        join_paths(meson.project_source_root(), 'libcinnamon-bg'),
        join_paths(meson.project_build_root(), 'libcinnamon-bg'),
    ],
    dependencies: libcinnamon_bg_dep,
    gobject_typesfile: 'libcinnamon-bg.types',
    main_xml: 'cinnamon-bg-docs.xml',
    scan_args: ['--rebuild-types', '--rebuild-sections'],
    mkdb_args: ['--xml-mode', '--output-format=xml'],
    ignore_headers: ['cinnamon-bg-enum-types.h', 'cinnamon-bg-item-private.h'],
)
