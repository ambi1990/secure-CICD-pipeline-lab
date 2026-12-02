def pair_equal_sum(nums: list[int]) -> list[tuple[int, int]] | None:
    if len(nums) % 2 != 0:
        return None

    nums_sorted = sorted(nums)
    left, right = 0, len(nums_sorted) - 1
    target_sum = nums_sorted[left] + nums_sorted[right]
    pairs: list[tuple[int, int]] = []

    while left < right:
        current_sum = nums_sorted[left] + nums_sorted[right]
        if current_sum != target_sum:
            return None
        pairs.append((nums_sorted[left], nums_sorted[right]))
        left += 1
        right -= 1

    return pairs


def main():
    print(pair_equal_sum([1, 2, 3, 4]))


if __name__ == "__main__":
    main()
