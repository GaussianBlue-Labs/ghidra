"""Unit tests for the ghidra_cleanup rules on small synthetic Ghidra-style snippets.

Run from the ghidra_cleanup directory:
    python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from ghidra_cleanup.rules import Cleaner  # noqa: E402


def clean(src: str, metadata=None):
    c = Cleaner(metadata=metadata)
    out = c.run(src)
    stats = {s["id"]: s for s in c.stats}
    return out, stats


class TestGuardsAndLabels(unittest.TestCase):
    def test_array_new_guard_removed_and_label_cleaned(self):
        src = """
undefined8 main(void)
{
  int *local_10;
  int local_4;
  local_4 = 0;
  if (0xfffffffffffffff < (ulong)(long)(local_4 + 1)) {
    __cxa_throw_bad_array_new_length();
    goto LAB_0010;
  }
  local_10 = operator_new__((long)(local_4 + 1) << 2);
  for (local_4 = 0; local_4 < 5; local_4 = local_4 + 1) {
LAB_0010:
    local_10[local_4] = 0;
  }
  return 0;
}
"""
        out, stats = clean(src)
        self.assertNotIn("__cxa_throw_bad_array_new_length", out)
        self.assertNotIn("goto", out)
        self.assertNotIn("LAB_", out)
        self.assertGreaterEqual(stats["R01"]["fired"], 2)
        self.assertIn("int main()", out)

    def test_other_throwing_if_is_not_removed(self):
        src = """
int f(int x)
{
  if (x < 0) {
    __cxa_throw_bad_array_new_length();
  }
  return x;
}
"""
        out, stats = clean(src)
        self.assertEqual(stats["R01"]["fired"], 0)
        self.assertIn("__cxa_throw_bad_array_new_length", out)


class TestShiftMaskCleanup(unittest.TestCase):
    def test_mask_stripped_when_range_provable(self):
        src = """
int h(int n)
{
  int local_4;
  for (local_4 = 1; local_4 < 0x11; local_4 = local_4 + 1) {
    n = n + (1 << ((byte)local_4 & 0x1f)) + (1 << ((byte)local_4 - 1 & 0x1f));
  }
  return n;
}
"""
        out, stats = clean(src)
        self.assertNotIn("0x1f", out)
        self.assertNotIn("& 31", out)
        self.assertNotIn("& 0x1f", out)
        self.assertIn("1 << ", out)
        self.assertIn("- 1", out)
        self.assertGreaterEqual(stats["R10"]["fired"], 2)

    def test_mask_kept_when_range_unknown(self):
        src = """
int g(int x)
{
  return 1 << ((byte)x & 0x1f);
}
"""
        out, stats = clean(src)
        self.assertIn("& 31", out)  # 0x1f decimalized, mask cannot be proven in range
        self.assertEqual(stats["R10"]["fired"], 0)
        self.assertTrue(any("not provable" in n for n in stats["R10"]["notes"]))


class TestPointerAndTypes(unittest.TestCase):
    def test_pointer_arith_to_index_and_new(self):
        src = """
undefined8 main(void)
{
  void *local_18;
  int local_14;
  int local_10;
  local_10 = 3;
  local_18 = operator_new__((long)(local_10 + 1) << 2);
  for (local_14 = 0; local_14 <= local_10; local_14 = local_14 + 1) {
    *(undefined4 *)((long)local_18 + (long)local_14 * 4) = local_14;
  }
  return 0;
}
"""
        out, stats = clean(src)
        self.assertNotIn("(long)", out)
        self.assertNotIn("operator_new__", out)
        self.assertNotIn("undefined", out)
        self.assertIn("new int[", out)
        self.assertRegex(out, r"\[\w+\] = ")
        self.assertGreaterEqual(stats["R04"]["fired"], 1)

    def test_minmax_reference_call_lowering(self):
        src = """
undefined8 main(void)
{
  void *local_18;
  int local_4;
  int local_8;
  int *piVar1;
  local_18 = operator_new__((long)(local_4 + 1) << 2);
  local_8 = *(int *)((long)local_18 + (long)local_4 * 4);
  piVar1 = std::min<int>((int *)((long)local_18 + (long)local_4 * 4), (int *)((long)local_18 + (long)local_8 * 4));
  local_4 = *piVar1;
  return 0;
}
"""
        out, stats = clean(src)
        self.assertNotIn("std::min<int>", out)
        self.assertNotIn("piVar1", out)
        self.assertNotIn("(int *)", out)
        self.assertRegex(out, r"std::min\([^,]+\[[^\]]+\], [^)]+\[[^\]]+\]\)")
        self.assertGreaterEqual(stats["R05"]["fired"], 1)


class TestBranchSelect(unittest.TestCase):
    def test_if_assign_lowered_to_minmax(self):
        src = """
int f(int a, int b)
{
  if (a < b) {
    b = a;
  }
  if (a > b) {
    a = b;
  }
  return a + b;
}
"""
        out, stats = clean(src)
        self.assertNotIn("if (", out)
        self.assertIn("b = std::min(a, b);", out)
        self.assertIn("a = std::min(a, b);", out)
        self.assertEqual(stats["R09"]["fired"], 2)


class TestIoAndDelete(unittest.TestCase):
    def test_io_chain_delete_guard_and_naming(self):
        src = """
undefined8 main(void)
{
  istream *piVar1;
  int local_4;
  int local_8;
  int *local_10;
  piVar1 = (istream *)std::istream::operator>>((istream *)std::cin,&local_4);
  std::istream::operator>>(piVar1,&local_8);
  local_10 = operator_new__((long)local_4 << 2);
  if (local_10 != (void *)0x0) {
    operator_delete__(local_10);
  }
  return 0;
}
"""
        out, stats = clean(src)
        self.assertIn("std::cin >> n >> q;", out)
        self.assertIn("int *a = new int[n];", out)
        self.assertIn("delete[] a;", out)
        self.assertNotIn("if (", out)
        self.assertNotIn("operator_delete__", out)
        self.assertNotIn("piVar1", out)
        self.assertGreaterEqual(stats["R06"]["fired"], 1)
        self.assertGreaterEqual(stats["R07"]["fired"], 1)
        self.assertGreaterEqual(stats["R08"]["fired"], 2)

    def test_includes_inferred(self):
        out, stats = clean("""
int f(int a, int b)
{
  if (a < b) { b = a; }
  return b;
}
""")
        self.assertIn("#include <algorithm>", out)
        self.assertNotIn("#include <iostream>", out)


class TestScopeAndNaming(unittest.TestCase):
    def test_loop_local_declarations_and_split_loop_var(self):
        src = """
int sum(int n)
{
  int local_4;
  int local_8;
  local_8 = 0;
  for (local_4 = 0; local_4 < n; local_4 = local_4 + 1) {
    local_8 = local_8 + local_4;
  }
  for (local_4 = 0; local_4 < n; local_4 = local_4 + 1) {
    local_8 = local_8 + 1;
  }
  return local_8;
}
"""
        out, stats = clean(src)
        self.assertEqual(out.count("for (int i = 0; i < n; i++)"), 2)
        self.assertNotIn("local_4", out)
        self.assertNotIn("local_8", out)
        self.assertIn("int v1", out)  # local_8 -> generic accumulator name

    def test_feature_less_function_still_gets_valid_names(self):
        src = """
int f(int a, int b)
{
  int local_4;
  local_4 = a + b;
  return local_4;
}
"""
        out, stats = clean(src)
        self.assertIn("int v1 = a + b;", out)
        self.assertNotIn("local_4", out)
        self.assertNotIn("#include", out)


class TestFullSample(unittest.TestCase):
    PRIOR = ("/home/xiao/.tingly-box-project/projects/63d4538f-784f-4f61-"
             "8890-305fc6dad8f4/library/outputs/decompile-attached-cpp-with-rosetta/")

    @unittest.skipUnless(os.path.exists(PRIOR + "pseudo_O0_main.c"), "prior run artifact not present")
    def test_sample_o0_known_properties(self):
        with open(self.PRIOR + "pseudo_O0_main.c", encoding="utf-8") as f:
            src = f.read()
        out, stats = clean(src)
        for bad in ("undefined", "local_", "(long)", "goto", "LAB_", "operator_new__",
                    "operator_delete__", "0x1f", "__cxa_throw"):
            self.assertNotIn(bad, out)
        self.assertIn("#include <iostream>", out)
        self.assertIn("#include <cmath>", out)
        self.assertIn("#include <algorithm>", out)
        self.assertIn("int main()", out)
        self.assertIn("std::cin >> n >> q;", out)
        self.assertIn("int *a = new int[n + 1];", out)
        self.assertIn("int **mn = new int *[n + 1];", out)
        self.assertIn("mn[i][k] = std::min(mn[i][k - 1], mn[i + (1 << (k - 1))][k - 1]);", out)
        self.assertIn("std::cout << mxv - mnv << std::endl;", out)


class TestFramePromotion(unittest.TestCase):
    SRC = """
undefined8 main(void)
{
  *(void **)((long)register0x00000020 + -8) = unaff_R15;
  *(undefined8 *)((long)register0x00000020 + -0x60) = 0x1011b3;
  std::istream::operator>>((istream *)std::cin, (int *)((long)register0x00000020 + -0x48));
  return 0;
}
"""
    META = {"stack_layout": ["-0x48 (4B) undefined4 local_48"]}

    def test_frame_slots_promoted_with_stack_layout(self):
        out, stats = clean(self.SRC, metadata=self.META)
        self.assertNotIn("register0x00000020", out)
        self.assertNotIn("unaff_R15", out)
        self.assertNotIn("0x1011b3", out)
        self.assertIn("std::cin >> n;", out)
        self.assertIn("stack_layout", " ".join(stats["R16"]["notes"]))
        self.assertGreaterEqual(stats["R16"]["fired"], 3)

    def test_frame_slots_promoted_without_metadata(self):
        out, stats = clean(self.SRC)
        self.assertNotIn("register0x00000020", out)
        self.assertIn("std::cin >> n;", out)
        self.assertIn("access inference", " ".join(stats["R16"]["notes"]))

    def test_unlisted_read_offset_left_with_note(self):
        src = """
int main(void)
{
  int x;
  x = *(int *)((long)register0x00000020 + -0x40);
  return x;
}
"""
        out, stats = clean(src, metadata={"stack_layout": ["-0x48 (4B) undefined4 local_48"]})
        self.assertIn("register0x00000020", out)
        self.assertTrue(any("absent from stack_layout" in n for n in stats["R16"]["notes"]))


class TestInvertedGuardUnwrap(unittest.TestCase):
    def test_guard_chain_and_wrapper_removed(self):
        src = """
undefined8 main(void)
{
  int n;
  do {
    if ((ulong)(long)(n + 1) < 0x1fffffffffffffff) {
      if ((ulong)(long)(n + 1) >> 0x3c == 0) {
        n = n + 1;
        goto L;
      }
    }
    __cxa_throw_bad_array_new_length();
    register0x00000020 = (BADSPACEBASE *)((long)register0x00000020 + -0x58);
  } while (true);
L:
  return n;
}
"""
        out, stats = clean(src)
        self.assertNotIn("__cxa_throw_bad_array_new_length", out)
        self.assertNotIn("BADSPACEBASE", out)
        self.assertNotIn("goto", out)
        self.assertNotIn("while", out)
        self.assertIn("n = n + 1;", out)
        self.assertGreaterEqual(stats["R17"]["fired"], 3)

    def test_non_guard_throw_left_unchanged(self):
        src = """
int f(int n)
{
  do {
    if (n < 0) {
      n = n + 1;
      goto L;
    }
    __cxa_throw_bad_array_new_length();
  } while (true);
L:
  return n;
}
"""
        out, stats = clean(src)
        self.assertEqual(stats["R17"]["fired"], 0)
        self.assertIn("__cxa_throw_bad_array_new_length", out)
        self.assertTrue(any("unsupported" in n for n in stats["R17"]["notes"]))


class TestInlinedEndl(unittest.TestCase):
    def test_endl_chain_reconstructed(self):
        src = """
int main(void)
{
  int x;
  long *v;
  long *f;
  code *w;
  x = 5;
  v = (long *)std::ostream::operator<<((ostream *)std::cout, x);
  f = *(long **)((long)v + *(long *)(*v + -0x18) + 0xf0);
  if (f == (long *)0x0) {
    auVar1 = std::__throw_bad_cast();
    do { } while (true);
  }
  if ((char)f[7] == '\\0') {
    std::ctype<char>::_M_widen_init();
    w = *(code **)(*f + 0x30);
    if (w != std::ctype<char>::do_widen) {
      *w(f, 10);
    }
  }
  std::ostream::put((char)v);
  std::ostream::flush();
  return 0;
}
"""
        out, stats = clean(src)
        self.assertIn("std::cout << x << std::endl;", out)
        self.assertNotIn("__throw_bad_cast", out)
        self.assertNotIn("_M_widen_init", out)
        self.assertNotIn("ostream::put", out)
        self.assertNotIn("flush", out)
        self.assertEqual(stats["R19"]["fired"], 1)

    def test_plain_ostream_shift_not_replaced(self):
        src = """
int main(void)
{
  std::ostream::operator<<((ostream *)std::cout, 1);
  return 0;
}
"""
        out, stats = clean(src)
        self.assertEqual(stats["R19"]["fired"], 0)
        self.assertNotIn("std::endl", out)


class TestLoopInductionAndDataflow(unittest.TestCase):
    def test_byte_offset_induction_normalized(self):
        src = """
int f(int n)
{
  int k, sum;
  long off, next;
  int *p;
  sum = 0;
  p = operator_new__(64);
  off = 0;
  k = 1;
  if (0 < n) {
    do {
      next = off + 4;
      sum = sum + *(int *)((long)p + off);
      k = k + 1;
      off = next;
    } while (k != 5);
  }
  return sum;
}
"""
        out, stats = clean(src)
        self.assertGreaterEqual(stats["R20"]["fired"], 1)
        self.assertIn("p[k - 1]", out)
        self.assertNotIn("off = next", out)
        self.assertNotIn("next", out)

    def test_induction_skipped_when_offset_live_after_loop(self):
        src = """
int f(int n)
{
  int k, sum;
  long off, next;
  int *p;
  sum = 0;
  p = operator_new__(64);
  off = 0;
  k = 1;
  if (0 < n) {
    do {
      next = off + 4;
      sum = sum + *(int *)((long)p + off);
      k = k + 1;
      off = next;
    } while (k != 5);
  }
  return sum + (int)off;
}
"""
        out, stats = clean(src)
        self.assertEqual(stats["R20"]["fired"], 0)
        self.assertIn("off = next;", out)

    def test_pointer_temp_typed_and_indexed(self):
        src = """
int f(int n)
{
  int **t;
  long p;
  int s;
  t = operator_new__((long)(n + 1) * 8);
  if (0 < n) {
    t[1] = operator_new__(0x44);
    p = t[1];
    s = *(int *)(p + 0);
  }
  return s;
}
"""
        out, stats = clean(src)
        self.assertGreaterEqual(stats["R21"]["fired"], 1)
        self.assertIn("int *p", out)
        self.assertIn("p[0]", out)

    def test_address_of_local_folded(self):
        src = """
int main(void)
{
  int local_3c;
  unsigned long local_58;
  local_58 = &local_3c;
  std::istream::operator>>((istream *)std::cin, local_58);
  return local_3c;
}
"""
        out, stats = clean(src)
        self.assertGreaterEqual(stats["R21"]["fired"], 1)
        self.assertNotIn("local_58", out)
        self.assertIn("std::cin >> n;", out)

    def test_live_range_split_on_conflicting_pointer_types(self):
        src = """
int f(int n)
{
  void *p;
  int **t;
  int *a;
  t = operator_new__((long)(n + 1) * 8);
  p = operator_new__(0x44);
  t[1] = p;
  p = t;
  a = p[1];
  return (int)(long)a;
}
"""
        out, stats = clean(src)
        self.assertGreaterEqual(stats["R21"]["fired"], 1)
        self.assertIn("int *p", out)
        self.assertIn("int **", out)
        self.assertNotIn("tVar", out)


class TestFullO2Sample(unittest.TestCase):
    PRIOR = TestFullSample.PRIOR

    @unittest.skipUnless(os.path.exists(PRIOR + "ghidra_export_O2_main.jsonl"),
                         "prior run artifact not present")
    def test_sample_o2_cleaned(self):
        import json
        rec = None
        with open(self.PRIOR + "ghidra_export_O2_main.jsonl", encoding="utf-8") as f:
            for line in f:
                d = json.loads(line)
                if d.get("func_name") == "main":
                    rec = d
                    break
        metadata = {k: rec.get(k) for k in ("stack_layout", "rodata", "param_regs", "entry", "arch")}
        out, stats = clean(rec["ghidra_pseudo"], metadata=metadata)
        for bad in ("register0x", "BADSPACEBASE", "unaff_", "local_", "iVar", "lVar", "uVar",
                    "pvVar", "puVar", "plVar", "pcVar", "dVar", "auVar", "& 31", "0x1f",
                    "goto", "LAB_", "code_r0x", "__cxa_throw", "_M_widen_init",
                    "__throw_bad_cast", "__libc_start_main", "operator_new__",
                    "operator_delete__", "std::istream::operator", "std::ostream::",
                    "put(", "flush("):
            self.assertNotIn(bad, out)
        self.assertIn("#include <iostream>", out)
        self.assertIn("#include <cmath>", out)
        self.assertIn("#include <algorithm>", out)
        self.assertIn("std::cin >> n >> q;", out)
        self.assertIn("std::cout << mxv - k << std::endl;", out)
        self.assertIn("std::min(", out)
        self.assertIn("std::max(", out)
        self.assertIn("1 << k", out)
        self.assertIn("1 << (k - 1)", out)
        self.assertGreater(stats["R16"]["fired"], 0)
        self.assertGreater(stats["R17"]["fired"], 0)
        self.assertGreater(stats["R18"]["fired"], 0)
        self.assertEqual(stats["R19"]["fired"], 1)
        self.assertGreater(stats["R20"]["fired"], 0)
        self.assertGreater(stats["R21"]["fired"], 0)


if __name__ == "__main__":
    unittest.main()
