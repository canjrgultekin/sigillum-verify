"""Compare independently generated recursive paths with the iterative verifier."""

import unittest
from hashlib import sha256

from sigillum_verify.format import InvalidSeal
from sigillum_verify.verifier import _inclusion


def tree(items):
    if len(items) == 1:
        return items[0], [[]]
    split = 1 << ((len(items) - 1).bit_length() - 1)
    left, left_paths = tree(items[:split])
    right, right_paths = tree(items[split:])
    root = sha256(b"\x01" + left + right).digest()
    return root, [p + [right.hex()] for p in left_paths] + [
        p + [left.hex()] for p in right_paths
    ]


class MerkleTests(unittest.TestCase):
    def test_complete_and_uneven_trees(self):
        leaves = [sha256(b"\x00" + i.to_bytes(2, "big")).digest() for i in range(513)]
        for size in [*range(1, 65), 127, 128, 129, 255, 256, 257, 511, 512, 513]:
            root, paths = tree(leaves[:size])
            for index, path in enumerate(paths):
                with self.subTest(size=size, index=index):
                    self.assertEqual(_inclusion(leaves[index], index, size, path), root)
                    with self.assertRaises(InvalidSeal):
                        _inclusion(leaves[index], index, size, path + ["00" * 32])
                    if path:
                        with self.assertRaises(InvalidSeal):
                            _inclusion(leaves[index], index, size, path[:-1])


if __name__ == "__main__":
    unittest.main()
