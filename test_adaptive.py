from defender import Defender

def test_adaptive():
    print("=" * 60)
    print("滑窗自适应测试")
    print("=" * 60)

    defender = Defender()
    print(f"初始阈值: {defender.threshold}")

    # 准备正常请求样本（10条不同内容，循环使用）
    normal_prompts = [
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

    # 发送120条正常请求（超过 update_interval: 100）
    print("\n📊 发送120条正常请求，触发阈值更新...")
    for i in range(120):
        prompt = normal_prompts[i % len(normal_prompts)]
        result = defender.scan(prompt)
        if (i + 1) % 20 == 0:
            print(f"  已处理 {i+1} 条，当前阈值: {defender.threshold:.2f}")

    print(f"\n最终阈值: {defender.threshold:.2f}")
    print("=" * 60)
    print("测试完成")

if __name__ == "__main__":
    test_adaptive()