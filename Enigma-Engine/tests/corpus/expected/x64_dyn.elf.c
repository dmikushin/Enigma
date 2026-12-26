

void _start(uint64_t param_1, char *param_2, uint64_t param_3, uint64_t param_4)
{
    uint32_t v_1;
    int32_t out_edx;
    char *v_2;
    void *v_3;
    v_1 = fib(10);
    prctl(v_1);
    syscall(v_1);
    v_2 = (char *)(uint64_t)v_1;
    ptrace();
    scanf(v_2);
    malloc((uint64_t)v_1);
    v_3 = (void *)(uint64_t)v_1;
    free(v_3);
    setvbuf(v_3,param_2,out_edx,param_4);
    write();
    getenv();
                    
                    
    (*_prctl)(v_1 + *_g_data);
    return;
}



void fib()
{
                    
                    
    (*_fib)();
    return;
}



void prctl()
{
                    
                    
    (*_prctl)();
    return;
}



void syscall()
{
                    
                    
    (*_syscall)();
    return;
}



void ptrace()
{
                    
                    
    (*_ptrace)();
    return;
}



int32_t scanf(char *param_1,...)
{
    int32_t v_1;
                    
                    
    v_1 = (*_scanf)();
    return v_1;
}



void * malloc(uint64_t param_1)
{
    void *v_1;
                    
                    
    v_1 = (void *)(*_malloc)();
    return v_1;
}



void free(void *param_1)
{
                    
                    
    (*_free)();
    return;
}



int32_t setvbuf(void *param_1, char *param_2, int32_t param_3, uint64_t param_4)
{
    int32_t v_1;
                    
                    
    v_1 = (*_setvbuf)();
    return v_1;
}



void write()
{
                    
                    
    (*_write)();
    return;
}



void getenv()
{
                    
                    
    (*_getenv)();
    return;
}

int32_t fib(int32_t param_1)
{
    int32_t v_1;
    int32_t v_2;
    v_2 = 0;
    for (; 1 < param_1; param_1 += -2) {
        v_1 = fib(param_1 + -1);
        v_2 += v_1;
    }
    return param_1 + v_2;
}

void func_0x1550()
{
                    
                    
    (*ptr_0x36e8)();
    return;
}

