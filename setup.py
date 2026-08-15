from setuptools import setup

setup(
    name="perplexity_defender",
    version="0.2.0",
    description="基于困惑度（Perplexity）的 GCG 攻击检测防御模块",
    author="YH",
    py_modules=["defender", "scan_result"],
    install_requires=[
        "torch>=2.0.0",
        "transformers>=4.28.0",
        "pyyaml>=6.0",
        "matplotlib>=3.6.0",
    ],
    python_requires=">=3.8",
)