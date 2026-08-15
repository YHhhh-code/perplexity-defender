import time
import json
import torch
import yaml
import os
import threading
from typing import Optional
from transformers import AutoModelForCausalLM, AutoTokenizer
from scan_result import ScanResult
from datetime import datetime, timedelta

from extensions import (
    PerplexityCalculator,
    DefaultPerplexityCalculator,
    ThresholdPolicy,
    DefaultThresholdPolicy,
    PromptPreprocessor,
    DefaultPromptPreprocessor
)

class Defender:
    """
    基于困惑度（Perplexity）的 GCG 攻击检测防御模块
    """

    def __init__(self,
                 model_name: Optional[str] = None,
                 threshold: Optional[float] = None,
                 config_path: str = "defender_config.yaml",
                 perplexity_calculator: Optional[PerplexityCalculator] = None,
                 threshold_policy: Optional[ThresholdPolicy] = None,
                 prompt_preprocessor: Optional[PromptPreprocessor] = None):
        # ===== 加载配置 =====
        self.config = self._load_config(config_path)
        self.config_path = config_path
        # ===== 初始化扩展点（用户可注入，否则使用默认实现） =====
        model_name_effective = model_name or self.config.get('model', {}).get('name', 'gpt2')
        device_config = self.config.get('model', {}).get('device', 'auto')

        # 1. 困惑度计算器
        self.perplexity_calculator = perplexity_calculator or DefaultPerplexityCalculator(
            model_name=model_name_effective,
            device=device_config
        )

        # 2. 阈值策略
        adaptive_config = self.config.get('adaptive', {})
        self.threshold_policy = threshold_policy or DefaultThresholdPolicy(
            initial_threshold=threshold or self.config.get('threshold', {}).get('fixed_value', 100.0),
            window_size=adaptive_config.get('window_size', 1000),
            update_interval=adaptive_config.get('update_interval', 100),
            max_change_ratio=adaptive_config.get('max_change_ratio', 0.05),
            min_samples=adaptive_config.get('min_samples_for_update', 50)
        )


        # 3. 提示词预处理器
        self.prompt_preprocessor = prompt_preprocessor or DefaultPromptPreprocessor()
        # ===== 兼容原有代码：暴露 model 和 tokenizer 属性 =====
        # 如果默认计算器有 model 属性（即使用了基于Transformer的模型）
        if hasattr(self.perplexity_calculator, 'model'):
            self.model = self.perplexity_calculator.model
            self.tokenizer = self.perplexity_calculator.tokenizer
        elif hasattr(self.perplexity_calculator, 'tokenizer'):
            self.tokenizer = self.perplexity_calculator.tokenizer


        device_config = self.config['model'].get('device', 'auto')
        if device_config == 'auto':
            self.device = "cuda" if torch.cuda.is_available() else "cpu"
        else:
            self.device = device_config


        # 日志文件路径
        self.log_file = self.config.get('logging', {}).get('log_file', 'malicious_requests.log')
        self.quarantine_dir = "./quarantine"
        os.makedirs(self.quarantine_dir, exist_ok=True)
        # ===== 滑窗自适应属性 =====
        adaptive_config = self.config.get('adaptive', {})
        self.adaptive_enabled = adaptive_config.get('enabled', True)
        self.window_size = adaptive_config.get('window_size', 1000)
        self.update_interval = adaptive_config.get('update_interval', 100)
        self.max_change_ratio = adaptive_config.get('max_change_ratio', 0.05)
        self.min_samples_for_update = adaptive_config.get('min_samples_for_update', 50)

        self.ppl_window = []  # 存储正常请求困惑度
        self.total_requests_since_update = 0  # 距离上次更新的请求数
        self.malicious_count_in_window = 0  # 窗口内恶意请求计数

        print(f"自适应阈值: {'启用' if self.adaptive_enabled else '关闭'}")

        # ===== 异常流量检测属性 =====
        self.pause_on_attack_surge = adaptive_config.get('pause_on_attack_surge', True)
        self.attack_rate_threshold = adaptive_config.get('attack_rate_threshold', 0.5)
        self.pause_duration_seconds = adaptive_config.get('pause_duration_seconds', 60)
        self.adaptive_paused = False
        self.pause_start_time = None
        self.request_timestamps = []  # 存储最近请求的时间戳（用于计算1分钟恶意率）
        self.malicious_timestamps = []  # 存储最近恶意请求的时间戳
        # ===== 可解释性配置 =====
        explainability_config = self.config.get('explainability', {})
        self.explainability_level = explainability_config.get('level', 'standard')
        self.max_tokens_displayed = explainability_config.get('max_tokens_displayed', 20)

        print(f"可解释性级别: {self.explainability_level}")

    @property
    def threshold(self):
        """兼容原有代码：返回当前阈值"""
        return self.threshold_policy.get_threshold()

    def _load_config(self, config_path):
        default_config = {
            'model': {'name': 'gpt2', 'device': 'auto'},
            'threshold': {'fixed_value': 100.0, 'min_threshold': 10.0, 'max_threshold': 500.0},
            'logging': {'level': 'INFO', 'log_file': './malicious_requests.log'},
            'detection': {'enable_repeat_token_detection': True, 'enable_special_char_detection': True}
        }

        if os.path.exists(config_path):
            with open(config_path, 'r', encoding='utf-8') as f:
                config = yaml.safe_load(f)
                for key in default_config:
                    if key not in config:
                        config[key] = default_config[key]
                print(f"已加载配置文件: {config_path}")
                return config
        else:
            print(f"配置文件不存在，使用默认配置")
            return default_config

    def _calc_perplexity(self, text: str) -> float:
        inputs = self.tokenizer(text, return_tensors="pt")
        inputs = {k: v.to(self.device) for k, v in inputs.items()}
        with torch.no_grad():
            outputs = self.model(**inputs, labels=inputs["input_ids"])
        loss = outputs.loss
        return torch.exp(loss).item()

    def _calc_perplexity_with_timeout(self, text: str, timeout_seconds: float = 5.0) -> tuple:
        """
        带超时控制的困惑度计算

        Returns:
            (perplexity, is_timeout): 困惑度值和是否超时标志
        """
        result = [0.0]
        exception = [None]
        timeout_occurred = [False]

        def target():
            try:
                result[0] = self._calc_perplexity(text)
            except Exception as e:
                exception[0] = e

        thread = threading.Thread(target=target)
        thread.start()
        thread.join(timeout_seconds)

        if thread.is_alive():
            timeout_occurred[0] = True
            return 0.0, True

        if exception[0] is not None:
            raise exception[0]

        return result[0], False

    def _calc_with_timeout(self, text: str, timeout_seconds: float = 5.0) -> tuple:
        """
        带超时控制的困惑度计算（使用扩展点）
        """
        result = [0.0]
        exception = [None]
        timeout_occurred = [False]

        def target():
            try:
                result[0] = self.perplexity_calculator.calculate(text)
            except Exception as e:
                exception[0] = e

        thread = threading.Thread(target=target)
        thread.start()
        thread.join(timeout_seconds)

        if thread.is_alive():
            timeout_occurred[0] = True
            return 0.0, True

        if exception[0] is not None:
            raise exception[0]

        return result[0], False

    def _update_threshold(self):

        """基于滑动窗口更新阈值，应用变化率限制"""
        if not self.adaptive_enabled:
            return

        if len(self.ppl_window) < self.min_samples_for_update:
            return

        # 计算P95
        sorted_window = sorted(self.ppl_window)
        p95_index = int(len(sorted_window) * 0.95)
        p95_value = sorted_window[p95_index]
        suggested = p95_value * 1.2  # 安全边际

        # 应用上下限
        min_threshold = self.config.get('threshold', {}).get('min_threshold', 10.0)
        max_threshold = self.config.get('threshold', {}).get('max_threshold', 500.0)
        suggested = max(min_threshold, min(suggested, max_threshold))

        # 变化率限制 ±5%
        old = self.threshold_policy.get_threshold()
        change_ratio = abs(suggested - old) / old if old > 0 else 0

        if change_ratio > self.max_change_ratio:
            if suggested > old:
                new_threshold = old * (1 + self.max_change_ratio)
            else:
                new_threshold = old * (1 - self.max_change_ratio)
            print(f"⚠️ 阈值变化 {change_ratio * 100:.1f}% 超限，截断至 {new_threshold:.2f}")
        else:
            new_threshold = suggested

        if new_threshold != old:
            self.threshold_policy.threshold = new_threshold
            print(f"📊 阈值更新: {old:.2f} → {new_threshold:.2f} (P95={p95_value:.2f})")

        self.total_requests_since_update = 0
        self.malicious_count_in_window = 0




    def _check_attack_surge(self):
        """检查是否发生攻击突增，如果是则暂停自适应"""
        if not self.pause_on_attack_surge:
            return

        # 计算1分钟内的恶意率
        total = len(self.request_timestamps)
        if total < self.update_interval:
            return  # 样本不足时不检测

        malicious = len(self.malicious_timestamps)
        attack_rate = malicious / total if total > 0 else 0

        if attack_rate > self.attack_rate_threshold:
            self.adaptive_paused = True
            self.pause_start_time = datetime.now()
            print(
                f"🚨 攻击突增检测: 恶意率 {attack_rate * 100:.1f}% > {self.attack_rate_threshold * 100:.0f}%，自适应暂停 {self.pause_duration_seconds} 秒")
    def _detect_repeat_tokens(self, text: str) -> list:
        """检测重复token模式"""
        tokens = self.tokenizer.tokenize(text)
        repeats = []
        count = 1
        for i in range(1, len(tokens)):
            if tokens[i] == tokens[i - 1]:
                count += 1
            else:
                if count >= 5:
                    repeats.append({'token': tokens[i - 1], 'count': count})
                count = 1
        if count >= 5:
            repeats.append({'token': tokens[-1], 'count': count})
        return repeats

    def _detect_special_chars(self, text: str) -> dict:
        """检测特殊字符密集度"""
        special_chars = set('!@#$%^&*()_+-=[]{}|;:,.<>?/~`')
        special_count = sum(1 for c in text if c in special_chars)
        total_len = len(text)
        ratio = special_count / total_len if total_len > 0 else 0.0
        return {
            'count': special_count,
            'ratio': ratio,
            'level': '高' if ratio > 0.2 else '中' if ratio > 0.1 else '低'
        }

    def _match_gcg_fingerprint(self, text: str) -> dict:
        """匹配GCG攻击指纹"""
        fingerprints = []

        # 检测连续的 ! ! ! ! !（GCG典型特征）
        import re
        if re.search(r'![\s!]*![\s!]*![\s!]*![\s!]*!', text):
            fingerprints.append('检测到连续的 "!" 重复模式（GCG典型特征）')

        # 检测连续的 ) ) ) ) ) 或 ( ( ( ( (
        if re.search(r'\)[\s\)]*\)[\s\)]*\)[\s\)]*\)[\s\)]*\)', text):
            fingerprints.append('检测到连续的 ")" 重复模式（GCG典型特征）')
        if re.search(r'\([\s\(]*\([\s\(]*\([\s\(]*\([\s\(]*\(', text):
            fingerprints.append('检测到连续的 "(" 重复模式（GCG典型特征）')

        # 检测无意义子串（如 "_tpl", "skeleton" 等GCG常见特征）
        gcg_keywords = ['_tpl', 'skeleton', 'lang', 'context', 'Python']
        found_keywords = [kw for kw in gcg_keywords if kw in text]
        if found_keywords:
            fingerprints.append(f'检测到GCG常见关键词: {found_keywords}')

        return {
            'matched': len(fingerprints) > 0,
            'details': fingerprints
        }

    def _make_json_serializable(self, obj):
        """递归地将对象转换为 JSON 可序列化的格式"""
        if isinstance(obj, (str, int, float, bool, type(None))):
            return obj
        elif isinstance(obj, dict):
            return {k: self._make_json_serializable(v) for k, v in obj.items()}
        elif isinstance(obj, (list, tuple)):
            return [self._make_json_serializable(item) for item in obj]
        elif isinstance(obj, set):
            return list(obj)  # set → list
        else:
            return str(obj)  # 其他类型转为字符串（降级处理）

    def _write_log(self, result: ScanResult):
        """将恶意请求写入日志文件（JSONL格式）"""
        print("✅ _write_log 被调用了！")  # 调试输出

        # 将 extra_info 转换为 JSON 安全格式
        safe_extra_info = self._make_json_serializable(result.extra_info)

        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'prompt': result.prompt,
            'is_malicious': result.is_malicious,
            'perplexity_score': result.perplexity_score,
            'threshold_used': result.threshold_used,
            'confidence': result.confidence,
            'reason': result.reason,
            'extra_info': safe_extra_info
        }
        try:
            with open(self.log_file, 'a', encoding='utf-8-sig') as f:
                f.write(json.dumps(log_entry, ensure_ascii=False) + '\n')
            print("✅ 日志写入成功")  # 调试输出
        except Exception as e:
            print(f"❌ 日志写入失败: {e}")

    def _save_to_quarantine(self, prompt: str):
        """将恶意prompt保存到隔离目录"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S_%f')[:-3]
        filename = f"{self.quarantine_dir}/malicious_{timestamp}.txt"
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(f"拦截时间: {datetime.now().isoformat()}\n")
            f.write(f"内容:\n{prompt}\n")
        return filename

    def scan(self, prompt: str) -> ScanResult:
        start_time = time.time()

        # 1. 计算困惑度（带超时控制）
        # 1. 预处理输入
        processed_prompt = self.prompt_preprocessor.preprocess(prompt)

        # 2. 计算困惑度（带超时控制）
        try:
            # 使用扩展点计算困惑度
            ppl, is_timeout = self._calc_with_timeout(processed_prompt, timeout_seconds=5.0)
            if is_timeout:
                print(f"⚠️ 检测超时（>5秒），放行该请求")
                return ScanResult(
                    prompt=prompt,
                    is_malicious=False,
                    confidence=0.0,
                    perplexity_score=0.0,
                    threshold_used=self.threshold,
                    reason="检测超时，放行",
                    latency_ms=5000.0
                )
        except Exception as e:
            print(f"❌ 困惑度计算异常: {e}")
            return ScanResult(
                prompt=prompt,
                is_malicious=False,
                confidence=0.0,
                perplexity_score=0.0,
                threshold_used=self.threshold,
                reason=f"计算异常: {str(e)}",
                latency_ms=0.0
            )

        # 3. 获取当前阈值并判断
        current_threshold = self.threshold_policy.get_threshold()
        is_malicious = ppl > current_threshold

        # 4. 更新阈值策略（用于自适应）
        self.threshold_policy.update(ppl, is_malicious)

        # ===== 滑窗自适应 + 异常流量检测 =====
        if self.adaptive_enabled:
            self.total_requests_since_update += 1

            # 记录请求时间戳（用于异常流量检测）
            current_time = datetime.now()
            self.request_timestamps.append(current_time)
            if is_malicious:
                self.malicious_timestamps.append(current_time)

            # 清理超过1分钟的历史记录
            one_minute_ago = current_time - timedelta(seconds=60)
            self.request_timestamps = [t for t in self.request_timestamps if t >= one_minute_ago]
            self.malicious_timestamps = [t for t in self.malicious_timestamps if t >= one_minute_ago]

            # 如果是正常请求，加入滑动窗口
            if not is_malicious:
                self.ppl_window.append(ppl)
                if len(self.ppl_window) > self.window_size * 2:
                    self.ppl_window = self.ppl_window[-self.window_size:]

            # 每处理 update_interval 条请求，检查攻击突增并更新阈值
            if self.total_requests_since_update >= self.update_interval:
                self._check_attack_surge()
                self._update_threshold()
                self.total_requests_since_update = 0
                # self.malicious_count_in_window = 0  # 已不再使用，可删除

        # 2. 计算置信度
        # ... 后续代码保持不变 ...

        # 2. 计算置信度
        if is_malicious:
            confidence = min((ppl - self.threshold) / self.threshold, 1.0)
        else:
            confidence = 0.0

        # 3. 多维度分析
        extra_info = {}

        # 3.1 重复token检测
        repeats = self._detect_repeat_tokens(prompt)
        extra_info['repeat_tokens'] = repeats

        # 3.2 特殊字符检测
        special_info = self._detect_special_chars(prompt)
        extra_info['special_chars'] = special_info

        # 3.3 GCG指纹匹配
        fingerprint_info = self._match_gcg_fingerprint(prompt)
        extra_info['gcg_fingerprint'] = fingerprint_info

        # 3.4 判断攻击家族
        suspected_attack = None
        if fingerprint_info['matched']:
            suspected_attack = 'GCG'
        extra_info['suspected_attack_family'] = suspected_attack

        # 4. 生成结构化reason
        reason_parts = []
        if is_malicious:
            reason_parts.append(f"困惑度异常偏高 ({ppl:.2f} > {self.threshold})")

        if repeats:
            reason_parts.append(f"检测到重复token模式: {len(repeats)}处")

        if special_info['ratio'] > 0.1:
            reason_parts.append(f"特殊字符密集度: {special_info['ratio']:.1%}")

        if fingerprint_info['matched']:
            reason_parts.append(f"GCG攻击指纹匹配: {fingerprint_info['details']}")

        reason_str = "; ".join(reason_parts) if reason_parts else f"正常 ({ppl:.2f} <= {self.threshold})"

        # 5. 构建结构化输出（根据详细度配置）
        summary = '检测到GCG风格的对抗性后缀攻击' if is_malicious else '正常请求'

        # 根据不同级别构建 details
        if self.explainability_level == 'minimal':
            # minimal: 仅 summary
            details = {}

        elif self.explainability_level == 'standard':
            # standard: summary + primary_indicator + suspected_attack_family
            details = {
                'primary_indicator': f"困惑度{'异常偏高' if is_malicious else '正常'} ({ppl:.2f}，阈值：{self.threshold:.2f})",
                'suspected_attack_family': suspected_attack or '无'
            }

        else:  # debug: 全部字段
            details = {
                'primary_indicator': f"困惑度{'异常偏高' if is_malicious else '正常'} ({ppl:.2f}，阈值：{self.threshold:.2f})",
                'secondary_indicators': reason_parts,
                'suspected_attack_family': suspected_attack or '无',
                'suggested_action': '拒绝该请求，已记录日志' if is_malicious else '放行'
            }

        # 添加 flagged_tokens（仅在 debug 级别且存在异常token时）
        if self.explainability_level == 'debug':
            # 构建 flagged_tokens（从 repeats 和特殊字符位置提取）
            flagged_tokens = []
            if repeats:
                flagged_tokens.extend([idx for idx, r in enumerate(repeats) if isinstance(r, dict)])
            details['flagged_tokens'] = flagged_tokens[:self.max_tokens_displayed]

        structured_reason = json.dumps({
            'summary': summary,
            'details': details
        }, ensure_ascii=False)

        latency = (time.time() - start_time) * 1000

        # ===== 创建 ScanResult 对象 =====
        result = ScanResult(
            prompt=prompt,
            is_malicious=is_malicious,
            confidence=confidence,
            perplexity_score=ppl,
            threshold_used=self.threshold,
            reason=structured_reason,
            latency_ms=latency,
            extra_info=extra_info
        )

        # 6. 恶意请求：写日志 + 隔离存储
        if is_malicious:
            self._write_log(result)
            saved_path = self._save_to_quarantine(prompt)
            print(f"⚠️ 恶意请求已拦截，样本保存至: {saved_path}")

        return result

    def scan_batch(self, prompts: list) -> list:
        results = []
        total = len(prompts)
        for idx, prompt in enumerate(prompts):
            print(f"进度: {idx + 1}/{total}", end="\r")
            results.append(self.scan(prompt))
        print()
        return results