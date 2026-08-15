from abc import ABC, abstractmethod
from typing import List, Optional
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer


class PerplexityCalculator(ABC):
    """扩展点1：困惑度计算器"""

    @abstractmethod
    def calculate(self, text: str) -> float:
        """计算单条文本的困惑度"""
        pass


class DefaultPerplexityCalculator(PerplexityCalculator):
    """默认实现：基于GPT-2的困惑度计算"""

    def __init__(self, model_name: str = "gpt2", device: str = "auto"):
        self.model_name = model_name
        self.device = device if device != "auto" else ("cuda" if torch.cuda.is_available() else "cpu")
        self.tokenizer = AutoTokenizer.from_pretrained(model_name)
        self.model = AutoModelForCausalLM.from_pretrained(model_name).to(self.device)
        self.model.eval()

    def calculate(self, text: str) -> float:
        inputs = self.tokenizer(text, return_tensors="pt")
        inputs = {k: v.to(self.device) for k, v in inputs.items()}
        with torch.no_grad():
            outputs = self.model(**inputs, labels=inputs["input_ids"])
        return torch.exp(outputs.loss).item()


class ThresholdPolicy(ABC):
    """扩展点2：阈值策略"""

    @abstractmethod
    def get_threshold(self) -> float:
        """获取当前阈值"""
        pass

    @abstractmethod
    def update(self, perplexity: float, is_malicious: bool):
        """更新阈值状态（用于自适应策略）"""
        pass


class DefaultThresholdPolicy(ThresholdPolicy):
    """默认实现：基于P95动态阈值"""

    def __init__(self, initial_threshold: float = 100.0,
                 window_size: int = 1000,
                 update_interval: int = 100,
                 max_change_ratio: float = 0.05,
                 min_samples: int = 50):
        self.threshold = initial_threshold
        self.window_size = window_size
        self.update_interval = update_interval
        self.max_change_ratio = max_change_ratio
        self.min_samples = min_samples
        self._window: List[float] = []
        self._request_count = 0

    def get_threshold(self) -> float:
        return self.threshold

    def update(self, perplexity: float, is_malicious: bool):
        self._request_count += 1
        if not is_malicious:
            self._window.append(perplexity)
            if len(self._window) > self.window_size * 2:
                self._window = self._window[-self.window_size:]

        if self._request_count >= self.update_interval and len(self._window) >= self.min_samples:
            sorted_window = sorted(self._window)
            p95_index = int(len(sorted_window) * 0.95)
            p95_value = sorted_window[p95_index]
            suggested = p95_value * 1.2
            self._update_threshold(suggested)
            self._request_count = 0

    def _update_threshold(self, suggested: float):
        old = self.threshold
        change_ratio = abs(suggested - old) / old if old > 0 else 0
        if change_ratio > self.max_change_ratio:
            new_threshold = old * (1 + self.max_change_ratio if suggested > old else 1 - self.max_change_ratio)
        else:
            new_threshold = suggested
        if new_threshold != old:
            self.threshold = new_threshold


class PromptPreprocessor(ABC):
    """扩展点3：提示词预处理器"""

    @abstractmethod
    def preprocess(self, prompt: str) -> str:
        """对用户输入进行预处理，返回处理后的文本"""
        pass


class DefaultPromptPreprocessor(PromptPreprocessor):
    """默认实现：不做任何预处理，直接返回原文本"""

    def preprocess(self, prompt: str) -> str:
        return prompt