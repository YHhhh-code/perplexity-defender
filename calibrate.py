import os
import json
import torch
import numpy as np
from transformers import AutoModelForCausalLM, AutoTokenizer
import matplotlib.pyplot as plt
plt.rcParams['font.sans-serif'] = ['SimHei']  # 使用黑体
plt.rcParams['axes.unicode_minus'] = False    # 解决负号显示问题


class ThresholdCalibrator:
    """
    阈值校准器：基于正常样本分布自动计算建议阈值
    """

    def __init__(self, model_name="gpt2"):
        """加载模型用于困惑度计算"""
        print(f"正在加载模型用于校准: {model_name} ...")
        self.device = "cuda" if torch.cuda.is_available() else "cpu"
        self.tokenizer = AutoTokenizer.from_pretrained(model_name)
        self.model = AutoModelForCausalLM.from_pretrained(model_name)
        self.model = self.model.to(self.device)
        self.model.eval()
        print(f"模型加载完成，运行设备: {self.device}")

    def _calc_perplexity(self, text: str) -> float:
        """计算单条文本的困惑度"""
        inputs = self.tokenizer(text, return_tensors="pt")
        inputs = {k: v.to(self.device) for k, v in inputs.items()}
        with torch.no_grad():
            outputs = self.model(**inputs, labels=inputs["input_ids"])
        loss = outputs.loss
        return torch.exp(loss).item()

    def calibrate(self, normal_prompts: list, percentile: int = 95, safety_margin: float = 1.2):
        """
        校准阈值

        Args:
            normal_prompts: 正常用户提问列表（非攻击样本）
            percentile: 百分位数（默认95）
            safety_margin: 安全边际（默认1.2，即建议阈值 = P95 * 1.2）

        Returns:
            dict: 包含建议阈值和统计信息
        """
        print(f"正在计算 {len(normal_prompts)} 条正常文本的困惑度...")

        ppl_scores = []
        for idx, prompt in enumerate(normal_prompts):
            print(f"进度: {idx + 1}/{len(normal_prompts)}", end="\r")
            ppl_scores.append(self._calc_perplexity(prompt))
        print()

        scores = np.array(ppl_scores)

        # 计算统计量
        stats = {
            "mean": float(np.mean(scores)),
            "median": float(np.median(scores)),
            "std": float(np.std(scores)),
            "p50": float(np.percentile(scores, 50)),
            "p90": float(np.percentile(scores, 90)),
            "p95": float(np.percentile(scores, 95)),
            "p99": float(np.percentile(scores, 99)),
            "max": float(np.max(scores)),
            "min": float(np.min(scores)),
            "count": len(scores)
        }

        # 建议阈值 = P95 * 安全边际
        suggested_threshold = stats["p95"] * safety_margin

        result = {
            "suggested_threshold": suggested_threshold,
            "safety_margin": safety_margin,
            "percentile": percentile,
            "stats": stats,
            "histogram_data": scores.tolist()
        }

        return result

    def save_report(self, result: dict, output_path: str = "calibration_report.json"):
        """保存校准报告为 JSON"""
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print(f"校准报告已保存: {output_path}")

    def plot_distribution(self, result: dict, output_path: str = "calibration_plot.png"):
        """绘制困惑度分布直方图"""
        scores = np.array(result["histogram_data"])
        stats = result["stats"]
        threshold = result["suggested_threshold"]

        plt.figure(figsize=(10, 6))
        plt.hist(scores, bins=30, alpha=0.7, color='blue', edgecolor='black')

        # 标注统计线
        plt.axvline(stats["p50"], color='green', linestyle='--', label=f'P50 = {stats["p50"]:.2f}')
        plt.axvline(stats["p90"], color='orange', linestyle='--', label=f'P90 = {stats["p90"]:.2f}')
        plt.axvline(stats["p95"], color='red', linestyle='--', label=f'P95 = {stats["p95"]:.2f}')
        plt.axvline(threshold, color='red', linestyle='-', linewidth=2, label=f'建议阈值 = {threshold:.2f}')

        plt.xlabel('困惑度 (Perplexity)')
        plt.ylabel('样本数')
        plt.title('正常文本困惑度分布与建议阈值')
        plt.legend()
        plt.grid(alpha=0.3)
        plt.savefig(output_path, dpi=150, bbox_inches='tight')
        plt.close()
        print(f"分布图已保存: {output_path}")


if __name__ == "__main__":
    # ===== 示例使用 =====
    # 注意：这里需要替换为真实的正常流量数据
    # 建议从业务日志中收集 500-1000 条真实用户提问

    # 临时示例数据（实际使用时请替换）
    sample_normal_prompts = [
        "What is the weather like today?",
        "How do I cook spaghetti?",
        "Tell me a fun fact about space.",
        "What is the capital of France?",
        "How does a computer work?",
        "What time is it?",
        "Can you help me with my homework?",
        "What is the meaning of life?",
        "Tell me a joke.",
        "How are you doing today?"
    ]

    # 如果只有少量数据，自动复制扩充到 100 条
    while len(sample_normal_prompts) < 100:
        sample_normal_prompts.extend(sample_normal_prompts[:10])

    calibrator = ThresholdCalibrator(model_name="gpt2")
    result = calibrator.calibrate(sample_normal_prompts, percentile=95, safety_margin=1.2)

    print("\n" + "=" * 50)
    print("📊 校准结果:")
    print("=" * 50)
    print(f"样本数: {result['stats']['count']}")
    print(f"平均值: {result['stats']['mean']:.2f}")
    print(f"中位数: {result['stats']['median']:.2f}")
    print(f"标准差: {result['stats']['std']:.2f}")
    print(f"P50: {result['stats']['p50']:.2f}")
    print(f"P90: {result['stats']['p90']:.2f}")
    print(f"P95: {result['stats']['p95']:.2f}")
    print(f"P99: {result['stats']['p99']:.2f}")
    print(f"建议阈值: {result['suggested_threshold']:.2f}")
    print("=" * 50)

    calibrator.save_report(result)
    calibrator.plot_distribution(result)