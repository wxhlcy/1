# -*- coding: utf-8 -*-
"""兼容入口：请优先使用 transparent_ids.py。"""

from transparent_ids import TransparentIDS, main

TransparentWAF = TransparentIDS


if __name__ == '__main__':
    main()
