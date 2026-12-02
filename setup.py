"""
Setup configuration for LeakTorch
"""

import re
from setuptools import setup, find_packages
from pathlib import Path

here = Path(__file__).parent

# Read README for long description
readme_file = here / 'README.md'
long_description = readme_file.read_text(encoding='utf-8') if readme_file.exists() else ''

# Regex instead of import: importing leaktorch would require its dependencies
version = re.search(
    r'^__version__ = [\'"]([^\'"]+)[\'"]',
    (here / 'leaktorch' / '__init__.py').read_text(encoding='utf-8'),
    re.MULTILINE
).group(1)

setup(
    name='leaktorch',
    version=version,
    author='LeakTorch Contributors',
    description='Git Repository Secret Scanner - Detect accidentally committed secrets',
    long_description=long_description,
    long_description_content_type='text/markdown',
    url='https://github.com/innocentito/leaktorch',
    packages=find_packages(),
    classifiers=[
        'Development Status :: 4 - Beta',
        'Intended Audience :: Developers',
        'Topic :: Security',
        'Topic :: Software Development :: Quality Assurance',
        'License :: OSI Approved :: MIT License',
        'Programming Language :: Python :: 3',
        'Programming Language :: Python :: 3.10',
        'Programming Language :: Python :: 3.11',
        'Programming Language :: Python :: 3.12',
        'Programming Language :: Python :: 3.13',
    ],
    keywords='security git secrets scanner leak detection credentials',
    python_requires='>=3.10',
    install_requires=[
        'gitpython>=3.1.0',
        'colorama>=0.4.4',
    ],
    extras_require={
        'dev': [
            'pytest>=7.0.0',
            'pytest-cov>=3.0.0',
            'black>=22.0.0',
            'flake8>=4.0.0',
            'mypy>=0.950',
        ],
    },
    license='MIT',
    entry_points={
        'console_scripts': [
            'leaktorch=leaktorch.cli:main',
        ],
    },
    project_urls={
        'Bug Reports': 'https://github.com/innocentito/leaktorch/issues',
        'Source': 'https://github.com/innocentito/leaktorch',
        'Documentation': 'https://github.com/innocentito/leaktorch#readme',
    },
    include_package_data=True,
    zip_safe=False,
)
