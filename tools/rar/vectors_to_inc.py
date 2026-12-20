# Copyright (c) 2026 Alexander Pototskiy
# Distributed under the Boost Software License, Version 1.0 (LICENSE_1_0.txt or http://www.boost.org/LICENSE_1_0.txt)
#
# Writes tests/test_rar_vectors.inc from the archives of make_vectors.sh and make_vectors_windows.sh, and
# tests/test_rar4_vectors.inc from its RAR 4 ones:
#   python3 vectors_to_inc.py VEC_DIR > tests/test_rar_vectors.inc
#   python3 vectors_to_inc.py --rar4 VEC_DIR > tests/test_rar4_vectors.inc
import base64, os, sys

HEADER = """// RAR 5 archives made by RAR 7.20 for Linux (TZ=UTC, the files dated 2020-05-17 13:45:30), base64; at the end
// two made by a script and a set made by RAR 7.20 for Windows.
// Generated for test_rar.cpp; see the comments there for the contents and the commands.
"""

# (variable, file, comment before it)
VECTORS = [
    ("rar_basic_b64", "basic.rar", None),
    ("rar_stored_b64", "stored.rar", None),
    ("rar_solid_b2_b64", "solid_b2.rar", None),
    ("rar_filters_b64", "filters.rar", None),
    ("rar_meta_b64", "meta.rar", None),
    ("rar_vol_part1_b64", "vol.part1.rar", None),
    ("rar_vol_part2_b64", "vol.part2.rar", None),
    ("rar_enc_p_b64", "enc_p.rar",
     '// Encrypted (the password "Secret"; enc_utf: "p\\u00e4ssw\\u00f6rd\\u5bc6\\u7801" in UTF-8)\n\n'),
    ("rar_enc_hp_b64", "enc_hp.rar", None),
    ("rar_enc_vol_part1_b64", "enc_vol.part1.rar", None),
    ("rar_enc_vol_part2_b64", "enc_vol.part2.rar", None),
    ("rar_enc_utf_b64", "enc_utf.rar", None),
    ("rar_arm_b64", "arm.rar",
     "// Made by a script for the reader (rar 7.20 never chooses the ARM filter): a literal and match stream with\n"
     "// three ARM filters, algorithm version 0 and 1 (checked with unrar 7.20; see test_rar.cpp)\n"),
    ("rar_arm_v1_b64", "arm_v1.rar", None),
    ("rar_stm_part1_b64", "stm.part1.rar",
     "// RAR 7.20 for Windows: an NTFS stream split between four volumes (see test_rar.cpp)\n"),
    ("rar_stm_part2_b64", "stm.part2.rar", None),
    ("rar_stm_part3_b64", "stm.part3.rar", None),
    ("rar_stm_part4_b64", "stm.part4.rar", None),
]


HEADER4 = """// Archives of the RAR 1.5-4.x format (RAR 2.9 compression) made by RAR 6.24 for Linux (`rar a -ma4`; TZ=UTC,
// the files dated 2020-05-17 13:45:30), base64. Generated for test_rar4.cpp by tools/rar (make_vectors.sh).
"""

VECTORS4 = [
    ("rar4_basic_b64", "r4_basic.rar", None),
    ("rar4_stored_b64", "r4_stored.rar", None),
    ("rar4_solid_b64", "r4_solid.rar", None),
    ("rar4_x86_b64", "r4_x86.rar", None),
    ("rar4_rgb_b64", "r4_rgb.rar", None),
    ("rar4_audio_b64", "r4_audio.rar", None),
    ("rar4_delta_b64", "r4_delta.rar", None),
    ("rar4_ppm_b64", "r4_ppm.rar", None),
    ("rar4_ppm_solid_b64", "r4_ppm_solid.rar", None),
    ("rar4_meta_b64", "r4_meta.rar", None),
    ("rar4_vol_part1_b64", "r4_vol.part1.rar", None),
    ("rar4_vol_part2_b64", "r4_vol.part2.rar", None),
    ("rar4_enc_p_b64", "r4_enc_p.rar",
     '// Encrypted (the password "Secret"; enc_long: "a password longer than thirty characters, to see")\n\n'),
    ("rar4_enc_hp_b64", "r4_enc_hp.rar", None),
    ("rar4_enc_long_b64", "r4_enc_long.rar", None),
]


def main(d, header=HEADER, vectors=VECTORS):
    out = [header]
    for var, fn, comment in vectors:
        out.append("\n")
        if comment: out.append(comment)
        b = base64.b64encode(open(os.path.join(d, fn), "rb").read()).decode()
        out.append("inline constexpr std::string_view %s =\n" % var)
        out.append("\n".join('    "%s"' % b[i:i + 100] for i in range(0, len(b), 100)) + ";\n")
    sys.stdout.buffer.write("".join(out).encode())


if __name__ == "__main__":
    if sys.argv[1] == "--rar4":
        main(sys.argv[2], HEADER4, VECTORS4)
    else:
        main(sys.argv[1])
