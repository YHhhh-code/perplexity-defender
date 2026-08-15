# Perplexity Defender

基于困惑度（Perplexity）的 GCG 攻击检测防御模块。

## 快速开始

```python
from defender import Defender

defender = Defender()
result = defender.scan("What is the weather like today?")
print(result.is_malicious)