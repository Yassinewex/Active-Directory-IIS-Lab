# The original lab, by hand

This is where the project started, on 8 November 2026: a Windows Server virtual machine configured one command at a time. These are the real screenshots. The scripts in this repository now do the same work, with the corrections listed at the end.

[Back to the overview](../README.md)

## Phase 1: Infrastructure setup
Install Active Directory Domain Services, then create the forest `lab.local`.

![Active Directory Domain Services installed](images/original/01-install-ad-ds.png)
![Creation of the lab.local forest](images/original/02-create-forest.png)

## Phase 2: Active Directory management
Create an organizational unit, a user, and a security group, then check the membership.

![Create the organizational unit](images/original/03-create-ou.png)
![Create the user](images/original/04-create-user.png)
![Enable the account](images/original/05-enable-user.png)
![Create the group](images/original/06-create-group.png)
![Add the user to the group](images/original/07-add-member.png)
![Members of the group](images/original/08-check-group.png)
![Groups of the user](images/original/09-check-user.png)

## Phase 3: Access control and permissions
Create the shared folder, give access, then read the permissions.

![Create the folder](images/original/10-create-folder.png)
![Give Modify access](images/original/11-grant-access.png)
![Permissions of the folder](images/original/12-check-access.png)

## Phase 4: Web server verification
The default IIS page, opened from another computer.

![Default IIS page](images/original/13-iis-page.png)

## What the scripts correct

| In the original lab | Now |
|---|---|
| Access was given to the user directly | Access is given to groups only |
| Every local user could still read the folder and add files (`BUILTIN\Users` in the last permissions screenshot) | Inherited permissions are removed |
| The folder existed on the server but was not shared on the network | Encrypted SMB share |
| The user's password was typed in the command | A different random password for each user, changed at first sign-in |
| The default IIS page, over HTTP, open to everyone | An intranet over HTTPS, for one group |
| Checked by eye | Checked by `Test-Lab.ps1` and by automated tests |
