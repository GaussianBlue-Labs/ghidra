
undefined8 main(void)

{
  undefined4 uVar1;
  int iVar2;
  undefined4 *puVar3;
  long lVar4;
  long lVar5;
  long *plVar6;
  code *pcVar7;
  undefined8 uVar8;
  istream *piVar9;
  void *pvVar10;
  long lVar11;
  void *pvVar12;
  long lVar13;
  long *plVar14;
  int iVar15;
  int iVar16;
  long lVar17;
  long lVar18;
  void *unaff_RBX;
  ulong uVar19;
  uint uVar20;
  int iVar21;
  int iVar22;
  ulong unaff_RBP;
  undefined8 *unaff_R12;
  undefined8 unaff_R13;
  undefined8 unaff_R14;
  void *unaff_R15;
  double dVar23;
  undefined1 auVar24 [16];
  
  do {
    *(void **)((long)register0x00000020 + -8) = unaff_R15;
    *(undefined8 *)((long)register0x00000020 + -0x10) = unaff_R14;
    *(undefined8 *)((long)register0x00000020 + -0x18) = unaff_R13;
    *(undefined8 **)((long)register0x00000020 + -0x20) = unaff_R12;
    *(ulong *)((long)register0x00000020 + -0x28) = unaff_RBP;
    *(void **)((long)register0x00000020 + -0x30) = unaff_RBX;
    *(undefined8 *)((long)register0x00000020 + -0x60) = 0x1011b3;
    piVar9 = (istream *)
             std::istream::operator>>((istream *)std::cin,(int *)((long)register0x00000020 + -0x48))
    ;
    *(undefined8 *)((long)register0x00000020 + -0x60) = 0x1011c0;
    std::istream::operator>>(piVar9,(int *)((long)register0x00000020 + -0x44));
    if ((ulong)(long)(*(int *)((long)register0x00000020 + -0x48) + 1) < 0x1fffffffffffffff) {
      unaff_RBP = 1;
      *(undefined8 *)((long)register0x00000020 + -0x60) = 0x1011ee;
      unaff_RBX = operator_new__((long)(*(int *)((long)register0x00000020 + -0x48) + 1) * 4);
      iVar22 = *(int *)((long)register0x00000020 + -0x48);
      if (0 < iVar22) {
        do {
          iVar22 = (int)unaff_RBP;
          uVar20 = iVar22 + 1;
          unaff_RBP = (ulong)uVar20;
          *(undefined8 *)((long)register0x00000020 + -0x60) = 0x101216;
          std::istream::operator>>((istream *)std::cin,(int *)((long)unaff_RBX + (long)iVar22 * 4));
          iVar22 = *(int *)((long)register0x00000020 + -0x48);
        } while ((int)uVar20 <= iVar22);
      }
      if ((ulong)(long)(iVar22 + 1) >> 0x3c == 0) {
        *(undefined8 *)((long)register0x00000020 + -0x60) = 0x10123d;
        unaff_R15 = operator_new__((long)(iVar22 + 1) * 8);
        iVar22 = *(int *)((long)register0x00000020 + -0x48);
        if (-1 < iVar22) {
          unaff_RBP = 0;
          do {
            iVar22 = (int)unaff_RBP;
            uVar20 = iVar22 + 1;
            unaff_RBP = (ulong)uVar20;
            unaff_R12 = (undefined8 *)((long)unaff_R15 + (long)iVar22 * 8);
            *(undefined8 *)((long)register0x00000020 + -0x60) = 0x101264;
            pvVar10 = operator_new__(0x44);
            *unaff_R12 = pvVar10;
            iVar22 = *(int *)((long)register0x00000020 + -0x48);
          } while ((int)uVar20 <= iVar22);
        }
        if ((ulong)(long)(iVar22 + 1) >> 0x3c == 0) goto code_r0x00101282;
      }
    }
    *(undefined8 *)((long)register0x00000020 + -0x60) = 0x101185;
    __cxa_throw_bad_array_new_length();
    register0x00000020 = (BADSPACEBASE *)((long)register0x00000020 + -0x58);
  } while( true );
LAB_00101318:
  do {
    lVar13 = 0;
    lVar18 = lVar11 + 4;
    do {
      iVar2 = (int)lVar13;
      if ((1 << ((byte)iVar21 & 0x1f)) + iVar2 <= iVar22) {
        lVar4 = *(long *)((long)unaff_R15 + lVar13 * 8 + 8);
        lVar17 = (long)((1 << ((byte)iVar21 - 1 & 0x1f)) + 1 + iVar2);
        iVar16 = *(int *)(lVar4 + lVar11);
        lVar5 = *(long *)((long)pvVar10 + lVar17 * 8);
        iVar15 = *(int *)(*(long *)((long)unaff_R15 + lVar17 * 8) + lVar11);
        if (iVar16 < iVar15) {
          iVar15 = iVar16;
        }
        *(int *)(lVar4 + lVar18) = iVar15;
        lVar4 = *(long *)((long)pvVar10 + lVar13 * 8 + 8);
        iVar16 = *(int *)(lVar5 + lVar11);
        iVar15 = *(int *)(lVar4 + lVar11);
        if (iVar16 < iVar15) {
          iVar16 = iVar15;
        }
        *(int *)(lVar4 + lVar18) = iVar16;
      }
      lVar13 = lVar13 + 1;
    } while (iVar2 + 2 <= iVar22);
    iVar21 = iVar21 + 1;
    lVar11 = lVar18;
  } while (iVar21 != 0x11);
  goto LAB_00101398;
code_r0x00101282:
  *(undefined8 *)((long)register0x00000020 + -0x60) = 0x10128f;
  pvVar10 = operator_new__((long)(iVar22 + 1) * 8);
  iVar22 = *(int *)((long)register0x00000020 + -0x48);
  if (-1 < iVar22) {
    iVar21 = 0;
    do {
      lVar11 = (long)iVar21;
      iVar21 = iVar21 + 1;
      *(undefined8 *)((long)register0x00000020 + -0x60) = 0x1012bd;
      pvVar12 = operator_new__(0x44);
      iVar22 = *(int *)((long)register0x00000020 + -0x48);
      *(void **)((long)pvVar10 + lVar11 * 8) = pvVar12;
    } while (iVar21 <= iVar22);
    if (0 < iVar22) {
      iVar21 = 1;
      do {
        lVar11 = (long)iVar21;
        iVar21 = iVar21 + 1;
        uVar1 = *(undefined4 *)((long)unaff_RBX + lVar11 * 4);
        puVar3 = *(undefined4 **)((long)pvVar10 + lVar11 * 8);
        **(undefined4 **)((long)unaff_R15 + lVar11 * 8) = uVar1;
        *puVar3 = uVar1;
      } while (iVar21 <= iVar22);
    }
  }
  lVar11 = 0;
  iVar21 = 1;
  do {
    if (0 < iVar22) goto LAB_00101318;
    iVar21 = iVar21 + 1;
    lVar11 = lVar11 + 4;
  } while (iVar21 != 0x11);
LAB_00101398:
  if (0 < *(int *)((long)register0x00000020 + -0x44)) {
    *(void **)((long)register0x00000020 + -0x50) = unaff_RBX;
    iVar22 = 0;
    *(undefined1 **)((long)register0x00000020 + -0x58) =
         (undefined1 *)((long)register0x00000020 + -0x3c);
    do {
      *(undefined8 *)((long)register0x00000020 + -0x60) = 0x1013f1;
      piVar9 = (istream *)
               std::istream::operator>>
                         ((istream *)std::cin,(int *)((long)register0x00000020 + -0x40));
      *(undefined8 *)((long)register0x00000020 + -0x60) = 0x1013fd;
      std::istream::operator>>(piVar9,*(int **)((long)register0x00000020 + -0x58));
      iVar21 = *(int *)((long)register0x00000020 + -0x3c);
      iVar2 = *(int *)((long)register0x00000020 + -0x40);
      *(undefined8 *)((long)register0x00000020 + -0x60) = 0x101420;
      dVar23 = log((double)(iVar21 - iVar2) + 1.0);
      lVar11 = (long)(int)(dVar23 / 0.6931471805599453);
      lVar18 = (long)((iVar21 + 1) - (1 << ((byte)(int)(dVar23 / 0.6931471805599453) & 0x1f)));
      iVar21 = *(int *)(*(long *)((long)pvVar10 + (long)iVar2 * 8) + lVar11 * 4);
      iVar16 = *(int *)(*(long *)((long)pvVar10 + lVar18 * 8) + lVar11 * 4);
      if (iVar16 <= iVar21) {
        iVar16 = iVar21;
      }
      iVar21 = *(int *)(*(long *)((long)unaff_R15 + lVar18 * 8) + lVar11 * 4);
      iVar2 = *(int *)(*(long *)((long)unaff_R15 + (long)iVar2 * 8) + lVar11 * 4);
      if (iVar2 < iVar21) {
        iVar21 = iVar2;
      }
      *(undefined8 *)((long)register0x00000020 + -0x60) = 0x101476;
      plVar14 = (long *)std::ostream::operator<<((ostream *)std::cout,iVar16 - iVar21);
      plVar6 = *(long **)((long)plVar14 + *(long *)(*plVar14 + -0x18) + 0xf0);
      if (plVar6 == (long *)0x0) {
        *(undefined8 *)((long)register0x00000020 + -0x60) = 0x101566;
        auVar24 = std::__throw_bad_cast();
        uVar8 = *(undefined8 *)((long)register0x00000020 + -0x58);
        uVar19 = (ulong)((long)register0x00000020 + -0x50) & 0xfffffffffffffff0;
        *(long *)(uVar19 - 8) = auVar24._0_8_;
        *(ulong *)(uVar19 - 0x10) = uVar19 - 8;
        *(undefined8 *)(uVar19 - 0x18) = 0x101595;
        __libc_start_main(main,uVar8,(undefined1 *)((long)register0x00000020 + -0x50),0,0,
                          auVar24._8_8_);
        do {
                    /* WARNING: Do nothing block with infinite loop */
        } while( true );
      }
      if ((char)plVar6[7] == '\0') {
        *(undefined8 *)((long)register0x00000020 + -0x60) = 0x1014a4;
        std::ctype<char>::_M_widen_init();
        pcVar7 = *(code **)(*plVar6 + 0x30);
        if (pcVar7 != std::ctype<char>::do_widen) {
          *(undefined8 *)((long)register0x00000020 + -0x60) = 0x1014c6;
          (*pcVar7)(plVar6,10);
        }
      }
      iVar22 = iVar22 + 1;
      *(undefined8 *)((long)register0x00000020 + -0x60) = 0x1013d0;
      std::ostream::put((char)plVar14);
      *(undefined8 *)((long)register0x00000020 + -0x60) = 0x1013d8;
      std::ostream::flush();
    } while (iVar22 < *(int *)((long)register0x00000020 + -0x44));
    unaff_RBX = *(void **)((long)register0x00000020 + -0x50);
  }
  *(void **)((long)register0x00000020 + -0x58) = pvVar10;
  iVar22 = 0;
  *(undefined8 *)((long)register0x00000020 + -0x60) = 0x1014fb;
  operator_delete__(unaff_RBX);
  lVar11 = *(long *)((long)register0x00000020 + -0x58);
  if (-1 < *(int *)((long)register0x00000020 + -0x48)) {
    do {
      pvVar10 = *(void **)((long)unaff_R15 + (long)iVar22 * 8);
      if (pvVar10 != (void *)0x0) {
        *(undefined8 *)((long)register0x00000020 + -0x60) = 0x101521;
        operator_delete__(pvVar10);
      }
      pvVar10 = *(void **)(lVar11 + (long)iVar22 * 8);
      if (pvVar10 != (void *)0x0) {
        *(undefined8 *)((long)register0x00000020 + -0x60) = 0x10152f;
        operator_delete__(pvVar10);
      }
      iVar22 = iVar22 + 1;
    } while (iVar22 <= *(int *)((long)register0x00000020 + -0x48));
  }
  *(long *)((long)register0x00000020 + -0x58) = lVar11;
  *(undefined8 *)((long)register0x00000020 + -0x60) = 0x101547;
  operator_delete__(unaff_R15);
  *(undefined8 *)((long)register0x00000020 + -0x60) = 0x101550;
  operator_delete__(*(void **)((long)register0x00000020 + -0x58));
  return 0;
}

