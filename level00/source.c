#include <stdio.h>
#include <stdlib.h>

int main(void)
{
    int num;

    puts("***********************************");
    puts("* \t     -Level00 -\t\t  *");
    puts(line);

    printf("%s", "password:");

    scanf("%d", &num);
    if (num == 5276){
        puts("\nAuthenticated!");
        system("/bin/sh");
    }
    else
        puts("\nInvalid Password!");
    return 0;
}