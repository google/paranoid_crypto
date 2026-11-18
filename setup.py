# Copyright 2022 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Simple package definition for using with `pip`."""

from distutils import spawn
import os

import platform
import subprocess
from pybind11.setup_helpers import build_ext
from pybind11.setup_helpers import Pybind11Extension
import setuptools

_PROJECT_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(_PROJECT_BASE_DIR, 'paranoid_crypto',
                       'VERSION')) as file:
  _VERSION = file.read().strip()

_BM_CC_SOURCES = [
    'paranoid_crypto/lib/randomness_tests/cc_util/berlekamp_massey.cc',
    'paranoid_crypto/lib/randomness_tests/cc_util/pybind/berlekamp_massey.cc',
]

_BM_CC_HEADERS = [
    'paranoid_crypto/lib/randomness_tests/cc_util/berlekamp_massey.h',
]

_EC_BATCH_CC_SOURCES = [
    'paranoid_crypto/lib/cc_util/ec_batch.cc',
    'paranoid_crypto/lib/cc_util/pybind/ec_batch.cc',
]

_EC_BATCH_CC_HEADERS = [
    'paranoid_crypto/lib/cc_util/ec_batch.h',
]

_RSA_BATCH_CC_SOURCES = [
    'paranoid_crypto/lib/cc_util/rsa_batch.cc',
    'paranoid_crypto/lib/cc_util/pybind/rsa_batch.cc',
]

_RSA_BATCH_CC_HEADERS = [
    'paranoid_crypto/lib/cc_util/rsa_batch.h',
]

_RSA_HW_CC_SOURCES = [
    'paranoid_crypto/lib/cc_util/rsa_hw.cc',
    'paranoid_crypto/lib/cc_util/pybind/rsa_hw.cc',
]

_RSA_HW_CC_HEADERS = [
    'paranoid_crypto/lib/cc_util/rsa_hw.h',
]


def _get_extra_compile_args():
  """Return extra compiler flags.

  The compiler flags enable the use of CPU instructions to speed up the code.
  In particular, the Berlekamp-Massey algorithm can be sped up significantly
  by using carryless multiplication.

  Returns:
    platform dependent compiler flags
  """
  arch = platform.machine()
  if arch in ('x86_64', 'AMD64'):
    # Tries to use _mm_clmulepi64_si128 to speed up Berlekamp-Massey.
    return ['-mpclmul']
  elif arch == 'aarch64':
    # Tries to use vmull_p64 to speed up Berlekamp-Massey.
    return ['-march=armv8-a+crypto']
  else:
    return []


_EXT_MODULES = [
    Pybind11Extension(
        'paranoid_crypto.lib.randomness_tests.cc_util.pybind.berlekamp_massey',
        sources=_BM_CC_SOURCES,
        depends=_BM_CC_HEADERS,
        include_dirs=['./'],
        extra_compile_args=_get_extra_compile_args(),
    ),
    Pybind11Extension(
        'paranoid_crypto.lib.cc_util.pybind.ec_batch',
        sources=_EC_BATCH_CC_SOURCES,
        depends=_EC_BATCH_CC_HEADERS,
        include_dirs=['./'],
        libraries=['gmp'],
        cxx_std=17,
    ),
    Pybind11Extension(
        'paranoid_crypto.lib.cc_util.pybind.rsa_batch',
        sources=_RSA_BATCH_CC_SOURCES,
        depends=_RSA_BATCH_CC_HEADERS,
        include_dirs=['./'],
        libraries=['gmp'],
        cxx_std=17,
    ),
    Pybind11Extension(
        'paranoid_crypto.lib.cc_util.pybind.rsa_hw',
        sources=_RSA_HW_CC_SOURCES,
        depends=_RSA_HW_CC_HEADERS,
        include_dirs=['./'],
        libraries=['gmp'],
        cxx_std=17,
    ),
]

# Tuple of proto message definitions to build Python bindings for. Paths must
# be relative to root directory.
_PARANOID_PROTOS = (
    'paranoid_crypto/paranoid.proto',
    'paranoid_crypto/lib/data/data.proto',
)


def _get_protoc_command():
  """Finds the protoc command."""
  if 'PROTOC' in os.environ and os.path.exists(os.environ['PROTOC']):
    return os.environ['PROTOC']
  else:
    filepath = spawn.find_executable('protoc')
    if filepath is not None:
      return filepath
  raise FileNotFoundError('Could not find protoc executable. Please install '
                          'protoc to compile the paranoid_crypto package.')


def _generate_proto(protoc, source):
  """Invokes the Protocol Compiler to generate a _pb2.py."""

  if not os.path.exists(source):
    raise FileNotFoundError('Cannot find required file: {}'.format(source))

  output = source.replace('.proto', '_pb2.py')

  if (os.path.exists(output) and
      os.path.getmtime(source) < os.path.getmtime(output)):
    # No need to regenerate if output is newer than source.
    return

  print('Generating {}...'.format(output))
  protoc_args = [protoc, '-I.', '--python_out=.', source]
  subprocess.run(args=protoc_args, check=True)


def _parse_requirements(filename):
  with open(os.path.join(_PROJECT_BASE_DIR, filename)) as f:
    return [
        line.rstrip()
        for line in f
        if not (line.isspace() or line.startswith('#'))
    ]


def main():
  # Generate compiled protocol buffers.
  protoc_command = _get_protoc_command()
  for proto_file in _PARANOID_PROTOS:
    _generate_proto(protoc_command, proto_file)

  setuptools.setup(
      name='paranoid_crypto',
      version=_VERSION,
      description='Paranoid checks for potential weaknessess on crypto'
      'artifacts mainly generated by black boxes.',
      author='Paranoid Developers',
      author_email='paranoid@google.com',
      long_description_content_type='text/markdown',
      # Contained modules and scripts.
      packages=setuptools.find_packages(),
      # PyPI package information.
      classifiers=[
          'Programming Language :: Python :: 3.9',
          'Topic :: Software Development :: Libraries',
      ],
      license='Apache 2.0',
      ext_modules=_EXT_MODULES,
      package_data={
          'paranoid_crypto': ['VERSION', 'lib/data/*.dat', 'lib/data/*.lzma']
      },
      keywords='paranoid cryptography',
      url='https://github.com/google/paranoid_crypto',
      install_requires=_parse_requirements('requirements.txt'),
      long_description=open('README.md').read(),
      cmdclass={'build_ext': build_ext},
  )


if __name__ == '__main__':
  main()
