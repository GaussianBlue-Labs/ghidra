
undefined8 main(void)

{
  undefined8 *puVar1;
  istream *piVar2;
  void *pvVar3;
  int *piVar4;
  ostream *this;
  double dVar5;
  int local_5c;
  int local_58;
  int local_54;
  int local_50;
  int local_4c;
  int local_48;
  int local_44;
  void *local_40;
  void *local_38;
  void *local_30;
  int local_24;
  int local_20;
  int local_1c;
  
  piVar2 = (istream *)std::istream::operator>>((istream *)std::cin,&local_50);
  std::istream::operator>>(piVar2,&local_54);
  if (0x1ffffffffffffffe < (ulong)(long)(local_50 + 1)) {
    __cxa_throw_bad_array_new_length();
    goto LAB_00101273;
  }
  local_30 = operator_new__((long)(local_50 + 1) << 2);
  for (local_1c = 1; local_1c <= local_50; local_1c = local_1c + 1) {
LAB_00101273:
    std::istream::operator>>((istream *)std::cin,(int *)((long)local_30 + (long)local_1c * 4));
  }
  if (0xfffffffffffffff < (ulong)(long)(local_50 + 1)) {
    __cxa_throw_bad_array_new_length();
    goto LAB_001012da;
  }
  local_38 = operator_new__((long)(local_50 + 1) << 3);
  for (local_1c = 0; local_1c <= local_50; local_1c = local_1c + 1) {
LAB_001012da:
    puVar1 = (undefined8 *)((long)local_1c * 8 + (long)local_38);
    pvVar3 = operator_new__(0x44);
    *puVar1 = pvVar3;
  }
  if (0xfffffffffffffff < (ulong)(long)(local_50 + 1)) {
    __cxa_throw_bad_array_new_length();
    goto LAB_0010133d;
  }
  local_40 = operator_new__((long)(local_50 + 1) << 3);
  for (local_1c = 0; local_1c <= local_50; local_1c = local_1c + 1) {
LAB_0010133d:
    puVar1 = (undefined8 *)((long)local_1c * 8 + (long)local_40);
    pvVar3 = operator_new__(0x44);
    *puVar1 = pvVar3;
  }
  for (local_1c = 1; local_1c <= local_50; local_1c = local_1c + 1) {
    **(undefined4 **)((long)local_38 + (long)local_1c * 8) =
         *(undefined4 *)((long)local_1c * 4 + (long)local_30);
    **(undefined4 **)((long)local_40 + (long)local_1c * 8) =
         *(undefined4 *)((long)local_1c * 4 + (long)local_30);
  }
  for (local_20 = 1; local_20 < 0x11; local_20 = local_20 + 1) {
    for (local_1c = 1; local_1c <= local_50; local_1c = local_1c + 1) {
      if (local_1c + (1 << ((byte)local_20 & 0x1f)) + -1 <= local_50) {
        piVar4 = std::min<int>((int *)(*(long *)((long)local_38 + (long)local_1c * 8) +
                                      (long)(local_20 + -1) * 4),
                               (int *)((long)(local_20 + -1) * 4 +
                                      *(long *)((long)local_38 +
                                               (long)(local_1c + (1 << ((byte)local_20 - 1 & 0x1f)))
                                               * 8)));
        *(int *)(*(long *)((long)local_38 + (long)local_1c * 8) + (long)local_20 * 4) = *piVar4;
        piVar4 = std::max<int>((int *)(*(long *)((long)local_40 + (long)local_1c * 8) +
                                      (long)(local_20 + -1) * 4),
                               (int *)((long)(local_20 + -1) * 4 +
                                      *(long *)((long)local_40 +
                                               (long)(local_1c + (1 << ((char)local_20 - 1U & 0x1f))
                                                     ) * 8)));
        *(int *)(*(long *)((long)local_40 + (long)local_1c * 8) + (long)local_20 * 4) = *piVar4;
      }
    }
  }
  for (local_24 = 0; local_24 < local_54; local_24 = local_24 + 1) {
    piVar2 = (istream *)std::istream::operator>>((istream *)std::cin,&local_58);
    std::istream::operator>>(piVar2,&local_5c);
    dVar5 = log((double)(local_5c - local_58) + 1.0);
    local_44 = (int)(dVar5 / 0.6931471805599453);
    piVar4 = std::min<int>((int *)(*(long *)((long)local_38 + (long)local_58 * 8) +
                                  (long)local_44 * 4),
                           (int *)((long)local_44 * 4 +
                                  *(long *)((long)local_38 +
                                           (long)((local_5c - (1 << ((byte)local_44 & 0x1f))) + 1) *
                                           8)));
    local_48 = *piVar4;
    piVar4 = std::max<int>((int *)(*(long *)((long)local_40 + (long)local_58 * 8) +
                                  (long)local_44 * 4),
                           (int *)((long)local_44 * 4 +
                                  *(long *)((long)local_40 +
                                           (long)((local_5c - (1 << ((byte)local_44 & 0x1f))) + 1) *
                                           8)));
    local_4c = *piVar4;
    this = (ostream *)std::ostream::operator<<((ostream *)std::cout,local_4c - local_48);
    std::ostream::operator<<(this,std::endl<char,std::char_traits<char>>);
  }
  if (local_30 != (void *)0x0) {
    operator_delete__(local_30);
  }
  for (local_1c = 0; local_1c <= local_50; local_1c = local_1c + 1) {
    if (*(long *)((long)local_38 + (long)local_1c * 8) != 0) {
      operator_delete__(*(void **)((long)local_38 + (long)local_1c * 8));
    }
    if (*(long *)((long)local_40 + (long)local_1c * 8) != 0) {
      operator_delete__(*(void **)((long)local_40 + (long)local_1c * 8));
    }
  }
  if (local_38 != (void *)0x0) {
    operator_delete__(local_38);
  }
  if (local_40 != (void *)0x0) {
    operator_delete__(local_40);
  }
  return 0;
}

