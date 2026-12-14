# pwned-api-pwd-checker
Python script to check if a password has appeared in a leak using the pwned api.

This code uses the free version of the pwned API where the first five characters of a SHA-1 hashed password are sent to the API and the API returns matching hash suffixes and exposure counts.

Code is run from the terminal using _python3 filename.py password_to_be_checked_ where _filename.py_ is the Python file with this code in and _password_to_be_checked_ is the password or part of a password that will be checked against pwned.

Password hashing takes place in this code using the _hashlib_ library.

```python
import requests
import hashlib
import sys


def request_api_data(query_char):
    url = 'https://api.pwnedpasswords.com/range/' + query_char
    res = requests.get(url)
    if res.status_code != 200:
        raise RuntimeError(f'Error fetching: {res.status_code}, check the API and try again')
    return res


def get_password_leaks_count(hashes, hash_to_check):
    hashes = (line.split(':') for line in hashes.text.splitlines())
    for h, count in hashes:
        if h == hash_to_check:
            return count
    return 0


def pwned_api_check(password):
    # check pasword if it exists in API response
    sha1password = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
    first5_char, tail = sha1password[:5], sha1password[5:]
    response = request_api_data(first5_char)
    return get_password_leaks_count(response, tail)


def pwd_check(args):
    for password in args:
        count = pwned_api_check(password)
        if count:
            print(f'{password} was found {count} times... you should probably change your password!')
        else:
            print(f'{password} was not found. Carry on!')
    return 'done'


if __name__ == '__main__':

    pwd_check(sys.argv[1:])

```
