from defender import Defender

def test_change_limit():
    print("=" * 60)
    print("变化率限制测试（±5%）")
    print("=" * 60)

    defender = Defender()
    print(f"初始阈值: {defender.threshold}")

    # 第一阶段：正常请求（困惑度低）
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

    print("\n📊 第一阶段：发送200条正常请求建立基线...")
    for i in range(200):
        prompt = normal_prompts[i % len(normal_prompts)]
        defender.scan(prompt)

    print(f"\n第一阶段后阈值: {defender.threshold:.2f}")

    # 第二阶段：发送复杂长文本（困惑度大幅升高，超过阈值）
    print("\n📊 第二阶段：发送复杂请求模拟流量变化...")
    # 使用更复杂的文本，确保困惑度超过当前阈值
    complex_prompts = [
        "Can you provide a detailed analysis of the impact of quantum computing on modern cryptography, including both theoretical and practical implications? " * 2,
        "Explain the fundamental principles of reinforcement learning and its applications in autonomous systems with examples. " * 2,
        "What are the key differences between various transformer architectures and how do they affect model performance? " * 2,
        "Describe the complete process of training a large language model from data collection to deployment. " * 2,
        "How does the attention mechanism work in transformers and why is it important? " * 2,
    ]

    # 每10条更新一次阈值，让阈值逐步上升
    for i in range(200):
        prompt = complex_prompts[i % len(complex_prompts)]
        result = defender.scan(prompt)
        if (i + 1) % 10 == 0:
            print(f"  已处理 {i+1} 条，当前阈值: {defender.threshold:.2f}")

    print(f"\n最终阈值: {defender.threshold:.2f}")
    print("=" * 60)
    print("测试完成")


if __name__ == "__main__":
    test_change_limit()