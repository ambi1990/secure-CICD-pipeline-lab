def mask_card(card: str) -> str:
    split_index = max(0,  len(card) - 4)
    return ("*" * split_index) + card[split_index:]


def main():
    print(mask_card("4111111111111111"))


if __name__ == "__main__":
    main()
