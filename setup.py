# Metadata and extension sources live in pyproject.toml. This shim only
# copies tgcrypto.pyi next to the built extension so wheels ship the stub;
# plain declarative config cannot place a top-level .pyi file in a wheel.
import os

from setuptools import setup
from setuptools.command.build_ext import build_ext


class BuildExtWithStub(build_ext):
    def run(self):
        super().run()
        self.copy_file("tgcrypto.pyi", os.path.join(self.build_lib, "tgcrypto.pyi"))


setup(cmdclass={"build_ext": BuildExtWithStub})
