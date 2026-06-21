#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    FILE *open_passfile = NULL;
    size_t read_bytes = 0;
    
    char username[100];
    char pass_file_content[48];
    char user_password[112];

    memset(username, 0, sizeof(username));
    memset(pass_file_content, 0, sizeof(pass_file_content));
    memset(user_password, 0, sizeof(user_password));

    open_passfile = fopen("./flag", "r");
    if (open_passfile == NULL) {
        fwrite("ERROR: failed to open password file\n", 1, 36, stderr);
        exit(1);
    }

    read_bytes = fread(pass_file_content, 1, 41, open_passfile);
    pass_file_content[strcspn(pass_file_content, "\n")] = '\0';
    fclose(open_passfile);

    puts("===== [ Secure Access System v1.0 ] =====");
    puts("/***************************************\\");
    puts("| You must login to access this system. |");
    puts("\\***************************************/");

    printf("--[ Username: ");
    fgets(username, 100, stdin);
    username[strcspn(username, "\n")] = '\0';

    // Prompt for Password
    printf("--[ Password: ");
    fgets(user_password, 100, stdin);
    user_password[strcspn(user_password, "\n")] = '\0';

    puts("*****************************************");

    // Validate password attempt against real token file contents
    if (strncmp(pass_file_content, user_password, 41) == 0) {
        printf("Greetings, %s!\n", username);
        system("/bin/sh");
        return 0;
    } else {
        printf(username); 
        puts(" does not have access!");
        exit(1);
    }
}