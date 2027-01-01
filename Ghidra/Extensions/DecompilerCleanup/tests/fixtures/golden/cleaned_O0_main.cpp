#include <iostream>
#include <cmath>
#include <algorithm>

int main()
{
    int n, q;
    std::cin >> n >> q;
    int *a = new int[n + 1];
    for (int i = 1; i <= n; i++)
    {
        std::cin >> a[i];
    }
    int **mn = new int *[n + 1];
    for (int i = 0; i <= n; i++)
    {
        mn[i] = new int[17];
    }
    int **mx = new int *[n + 1];
    for (int i = 0; i <= n; i++)
    {
        mx[i] = new int[17];
    }
    for (int i = 1; i <= n; i++)
    {
        mn[i][0] = a[i];
        mx[i][0] = a[i];
    }
    for (int k = 1; k <= 16; k++)
    {
        for (int i = 1; i <= n; i++)
        {
            if (i + (1 << k) - 1 <= n)
            {
                mn[i][k] = std::min(mn[i][k - 1], mn[i + (1 << (k - 1))][k - 1]);
                mx[i][k] = std::max(mx[i][k - 1], mx[i + (1 << (k - 1))][k - 1]);
            }
        }
    }
    for (int qi = 0; qi < q; qi++)
    {
        int l, r;
        std::cin >> l >> r;
        int k = (int)(std::log((double)(r - l) + 1.0) / 0.6931471805599453);
        int mnv = std::min(mn[l][k], mn[r - (1 << k) + 1][k]);
        int mxv = std::max(mx[l][k], mx[r - (1 << k) + 1][k]);
        std::cout << mxv - mnv << std::endl;
    }
    delete[] a;
    for (int i = 0; i <= n; i++)
    {
        delete[] mn[i];
        delete[] mx[i];
    }
    delete[] mn;
    delete[] mx;
    return 0;
}
