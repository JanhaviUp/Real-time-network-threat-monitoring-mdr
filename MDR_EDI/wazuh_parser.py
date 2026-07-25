from utils.wazuh_parser import load_and_parse_alerts


if __name__ == "__main__":
    parsed_data = load_and_parse_alerts()
    print(parsed_data)
