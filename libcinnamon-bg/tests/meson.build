test_item = executable('test-item',
  ['test-item.c'],
  include_directories: [rootInclude, include_directories('..')],
  link_with: libcinnamon_bg,
  dependencies: cinnamon_bg_deps,
)
test('bg-item', test_item)

test_list = executable('test-list',
  ['test-list.c'],
  include_directories: [rootInclude, include_directories('..')],
  link_with: libcinnamon_bg,
  dependencies: cinnamon_bg_deps,
)
test('bg-list', test_list)
