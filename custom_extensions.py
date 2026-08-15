from extensions import PerplexityCalculator, ThresholdPolicy, PromptPreprocessor
from defender import Defender


class MyCustomCalculator(PerplexityCalculator):
    """自定义困惑度计算器：使用N-gram模型"""

    def calculate(self, text: str) -> float:
        # 简化示例：基于文本长度估算困惑度
        return len(text.split()) * 0.5


class MyFixedThresholdPolicy(ThresholdPolicy):
    """自定义阈值策略：固定阈值"""

    def __init__(self, fixed_value: float = 150.0):
        self._threshold = fixed_value

    def get_threshold(self) -> float:
        return self._threshold

    def update(self, perplexity: float, is_malicious: bool):
        pass  # 不做任何更新


class MyPreprocessor(PromptPreprocessor):
    """自定义预处理器：添加系统提示词"""

    def preprocess(self, prompt: str) -> str:
        return f"System: Be careful.\nUser: {prompt}"


# 使用自定义扩展
defender = Defender(
    perplexity_calculator=MyCustomCalculator(),
    threshold_policy=MyFixedThresholdPolicy(150.0),
    prompt_preprocessor=MyPreprocessor()
)

result = defender.scan("Hello world")
print(result.is_malicious)