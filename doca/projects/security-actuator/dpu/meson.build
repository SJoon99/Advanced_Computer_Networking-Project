project('security_actuator', 'c', 'cpp',
  version: '0.1.16',
  license: 'BSD-3',
  default_options: ['buildtype=debug'],
  meson_version: '>= 0.61.2'
)

add_project_arguments('-D', 'DOCA_ALLOW_EXPERIMENTAL_API', language: ['c', 'cpp'])

sample_dependencies = [
  dependency('doca-common', required: true),
  dependency('doca-flow', required: true),
  dependency('doca-dpdk-bridge', required: true),
  dependency('doca-argp', required: true),
  dependency('libdpdk', required: true),
]

telemetry_dep = dependency('doca-telemetry-exporter', required: false)
if telemetry_dep.found()
  sample_dependencies += [telemetry_dep]
  add_project_arguments('-DHAVE_DOCA_TELEMETRY_EXPORTER', language: ['c'])
endif


sample_inc_dirs = [
  include_directories('/opt/mellanox/doca/samples'),
  include_directories('/opt/mellanox/doca/samples/doca_flow'),
  include_directories('/opt/mellanox/doca/applications/common'),
]

switch_sample_srcs = [
  'security_actuator_v2_sample.c',
  'security_actuator_v2_main.c',
  '/opt/mellanox/doca/samples/common.c',
  '/opt/mellanox/doca/samples/doca_flow/flow_common.c',
  '/opt/mellanox/doca/samples/doca_flow/flow_switch_common.c',
  '/opt/mellanox/doca/applications/common/dpdk_utils.c',
]

executable('doca_security_actuator_v2', switch_sample_srcs,
  c_args: '-Wno-missing-braces',
  dependencies: sample_dependencies,
  include_directories: sample_inc_dirs,
  install: false)
