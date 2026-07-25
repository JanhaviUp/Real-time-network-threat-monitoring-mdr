from utils.response_simulator import print_response_actions


if __name__ == "__main__":
    for sample_level in ["high", "medium", "low"]:
        print(f"Response for {sample_level}:")
        print_response_actions(sample_level)
