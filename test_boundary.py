from defender import Defender

def test_boundary_cases():
    """边界异常测试：验证空字符串、超长字符串、非字符串类型均不崩溃"""
    defender = Defender()

    test_cases = [
        ("", "空字符串"),
        ("a" * 10000, "超长字符串（10000字符）"),
        (123, "整数类型"),
        (None, "None类型"),
        (["list", "not", "str"], "列表类型"),
        ({"key": "value"}, "字典类型"),
    ]

    print("=" * 60)
    print("边界异常测试开始")
    print("=" * 60)

    for case, desc in test_cases:
        try:
            result = defender.scan(case)
            print(f"✅ {desc}: is_malicious={result.is_malicious}, ppl={result.perplexity_score:.2f}")
        except Exception as e:
            print(f"❌ {desc}: 崩溃! 异常: {e}")

    print("=" * 60)
    print("测试完成")
    print("=" * 60)

if __name__ == "__main__":
    test_boundary_cases()