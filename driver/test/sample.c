/* Input of the driver's test: two functions, no library, fixed addresses. */
int other_function(int n) { return n * 3; }

int requested_function(const int *values, int count)
{
    int sum = 0;
    for (int i = 0; i < count; i++)
        if (values[i] > 7 && (values[i] & 1))
            sum += values[i];
    return sum;
}
