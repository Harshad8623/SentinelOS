/* Read-only Linux /proc process count. No privileges needed. */
#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
static int is_pid(const char *name) {
    if (!*name) return 0;
    for (; *name; ++name) if (!isdigit((unsigned char)*name)) return 0;
    return 1;
}
int main(void) {
    DIR *dir = opendir("/proc");
    if (!dir) { perror("/proc"); return 1; }
    unsigned long count = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) if (is_pid(entry->d_name)) ++count;
    if (closedir(dir) != 0) { perror("closedir"); return 1; }
    printf("{\"visible_proc_entries\":%lu}\n", count);
    return 0;
}
