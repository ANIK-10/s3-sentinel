#!/bin/sh
# Builds build/lambda (numpy + our code, NO scikit-learn/pandas) for the Python 3.12 x86_64 Lambda runtime.
set -e
cd "$(dirname "$0")/.."
rm -rf build/lambda && mkdir -p build/lambda
pip install --quiet --target build/lambda --platform manylinux2014_x86_64 --implementation cp \
    --python-version 3.12 --only-binary=:all: --upgrade numpy
cp -r sentinel_core lambda_fn build/lambda/
find build/lambda -name __pycache__ -prune -exec rm -rf {} + ; rm -rf build/lambda/numpy/tests
du -sh build/lambda | sed 's/^/unzipped size: /'
