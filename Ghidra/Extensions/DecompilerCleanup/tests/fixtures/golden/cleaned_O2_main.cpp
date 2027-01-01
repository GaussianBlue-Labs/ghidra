#include <iostream>
#include <cmath>
#include <algorithm>

int main()
{
    int n, q;
    unsigned int v1;
    int *a;
    int k;
    long v2;
    int v3, mxv;
    std::cin >> n >> q;
    unsigned long v4 = 1;
    int *a2 = new int[n + 1];
    int v5 = n;
    if (0 < v5)
    {
        do
        {
            v5 = (int)v4;
            v1 = v5 + 1;
            v4 = (unsigned long)v1;
            std::cin >> a2[v5];
            v5 = n;
        }
        while ((int)v1 <= v5);
    }
    int **t = new int *[v5 + 1];
    v5 = n;
    if (-1 < v5)
    {
        v4 = 0;
        do
        {
            v5 = (int)v4;
            v1 = v5 + 1;
            v4 = (unsigned long)v1;
            a = new int[17];
            t[v5] = a;
            v5 = n;
        }
        while ((int)v1 <= v5);
    }
    int **t2 = new int *[v5 + 1];
    v5 = n;
    if (-1 < v5)
    {
        k = 0;
        do
        {
            v2 = (long)k;
            k = k + 1;
            int *a3 = new int[17];
            v5 = n;
            t2[v2] = a3;
        }
        while (k <= v5);
        if (0 < v5)
        {
            k = 1;
            do
            {
                v2 = (long)k;
                k = k + 1;
                int v6 = a2[v2];
                t[v2][0] = v6;
                t2[v2][0] = v6;
            }
            while (k <= v5);
        }
    }
    v2 = 0;
    k = 1;
    if (0 < v5)
    {
        do
        {
            long v7 = 0;
            do
            {
                v3 = (int)v7;
                if ((1 << k) + v3 <= v5)
                {
                    int *v8 = t[v7 + 1];
                    long v9 = (long)((1 << (k - 1)) + 1 + v3);
                    mxv = v8[k - 1];
                    int *v10 = t2[v9];
                    int mnv = t[v9][k - 1];
                    mnv = std::min(mxv, mnv);
                    v8[k] = mnv;
                    v8 = t2[v7 + 1];
                    mxv = v10[k - 1];
                    mnv = v8[k - 1];
                    mxv = std::max(mxv, mnv);
                    v8[k] = mxv;
                }
                v7 = v7 + 1;
            }
            while (v3 + 2 <= v5);
            k = k + 1;
        }
        while (k != 17);
    }
    if (0 < q)
    {
        int *v11 = a2;
        v5 = 0;
        do
        {
            int l, r;
            std::cin >> l >> r;
            k = r;
            v3 = l;
            double d = std::log((double)(k - v3) + 1.0);
            v2 = (long)(int)(d / 0.6931471805599453);
            long v12 = (long)(k + 1 - (1 << (int)(d / 0.6931471805599453)));
            k = t2[v3][v2];
            mxv = t2[v12][v2];
            mxv = std::max(mxv, k);
            k = t[v12][v2];
            v3 = t[v3][v2];
            k = std::min(v3, k);
            std::cout << mxv - k << std::endl;
            v5 = v5 + 1;
        }
        while (v5 < q);
        a2 = v11;
    }
    int **v13 = t2;
    v5 = 0;
    delete[] a2;
    int **v14 = v13;
    if (-1 < n)
    {
        do
        {
            a = t[v5];
            delete[] a;
            int *v15 = v14[v5];
            delete[] v15;
            v5 = v5 + 1;
        }
        while (v5 <= n);
    }
    int **v16 = v14;
    delete[] t;
    delete[] v16;
    return 0;
}
