/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Whether a file that holds a key is still for its owner alone. A copy of the folder loses its rights: by mail, or on a
 * USB key. Whoever reads the key signs in the place of its owner.
 */
#ifndef EXAMPLES_PRIVATE_FILE_H
#define EXAMPLES_PRIVATE_FILE_H

#include "durable_files.h"

#ifdef _WIN32

/* After windows.h, which it needs. */
#include <aclapi.h>

/* Room for the name of a user, as Windows keeps it. */
#define USER_CAPACITY 256u

/* Who runs this program. The answer points into `room`, and is NULL when the system does not say. */
static PSID user_of_this_program(TOKEN_USER room[USER_CAPACITY / sizeof(TOKEN_USER)]) {
    HANDLE token = NULL;
    DWORD length = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return NULL;
    }
    int is_known = GetTokenInformation(token, TokenUser, room, USER_CAPACITY, &length) != 0;
    CloseHandle(token);
    return is_known ? room->User.Sid : NULL;
}

/* Whether rights given to `who` stay with the owner, the system and the administrators, who read every file anyway. */
static int is_one_of_the_owners(PSID who, PSID user) {
    return EqualSid(who, user) || IsWellKnownSid(who, WinCreatorOwnerRightsSid) ||
           IsWellKnownSid(who, WinLocalSystemSid) || IsWellKnownSid(who, WinBuiltinAdministratorsSid);
}

/* A file without a list of rights is open to everyone. */
static int are_rights_for_the_owners_alone(PACL rights, PSID user) {
    if (rights == NULL || user == NULL) {
        return 0;
    }
    for (DWORD i = 0; i < rights->AceCount; i++) {
        void *entry = NULL;
        if (!GetAce(rights, i, &entry)) {
            return 0;
        }
        const ACE_HEADER *header = (const ACE_HEADER *)entry;
        if (header->AceType == ACCESS_DENIED_ACE_TYPE) {
            continue;
        }
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE ||
            !is_one_of_the_owners((PSID)&((ACCESS_ALLOWED_ACE *)entry)->SidStart, user)) {
            return 0;
        }
    }
    return 1;
}

static int is_for_its_owner_alone(const char *path) {
    TOKEN_USER user[USER_CAPACITY / sizeof(TOKEN_USER)];
    PACL rights = NULL;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    DWORD error =
        GetNamedSecurityInfoA(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &rights, NULL, &descriptor);
    if (error != ERROR_SUCCESS) {
        SetLastError(error);
        return failed("cannot open", path);
    }
    int is_private = are_rights_for_the_owners_alone(rights, user_of_this_program(user));
    LocalFree(descriptor);
    if (!is_private) {
        /* The first command takes away the rights written on the file itself, the second one those of its folder. */
        fprintf(stderr,
                "%s: others can read this key: icacls \"%s\" /reset && icacls \"%s\" /inheritance:r /grant:r "
                "\"%%USERNAME%%:F\"\n",
                path, path, path);
    }
    return is_private;
}

#else

static int is_for_its_owner_alone(const char *path) {
    struct stat found;
    if (stat(path, &found) != 0) {
        return failed("cannot open", path);
    }
    if ((found.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        fprintf(stderr, "%s: others can read this key: chmod 600 %s\n", path, path);
        return 0;
    }
    return 1;
}

#endif

#endif
