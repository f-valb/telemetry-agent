from setuptools import setup, find_packages

setup(
    name="telemetry-agent",
    version="0.1.0",
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    install_requires=[
        "click>=8.1",
        "rich>=13.0",
        "httpx>=0.27",
        "pandas>=2.1",
        "pyyaml>=6.0",
    ],
    entry_points={
        "console_scripts": [
            "telemetry-agent=telemetry_agent.cli:cli",
        ],
    },
    python_requires=">=3.9",
)
