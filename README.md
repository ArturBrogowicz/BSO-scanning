# BSO-scanning

Skrypty, które łączą komputer z siecią VPN (WireGuard) i zlecają serwerowi GVM/OpenVAS skan podatności tego komputera. Jedno polecenie zestawia tunel, przygotowuje środowisko Pythona, uruchamia skan i po jego zakończeniu zamyka tunel.

Dostępne są wersje dla Linuksa (Debian/Ubuntu) i Windowsa.

## Jak to działa

```mermaid
flowchart LR
    K["Skanowany komputer<br/>10.0.0.3"] <-->|"tunel WireGuard<br/>UDP 51820"| V["Serwer VPN<br/>10.0.0.1"]
    V <--> G["Serwer GVM/OpenVAS<br/>10.0.0.2, GMP przez TLS, port 9390"]
```

1. `tunel.sh` lub `tunel.bat` instaluje WireGuard, jeśli go brakuje, i zestawia tunel `wg0`.
2. Skrypt tworzy wirtualne środowisko Pythona i instaluje w nim zależności.
3. `skan.py` łączy się z GVM i zatrzymuje aktywne zadania skanowania.
4. Następnie przygotowuje na serwerze listę portów (TCP 1–65535), cel skanu i kopię konfiguracji *Full and fast*.
5. Tworzy i uruchamia zadanie `Scan-<adres IP>`, a potem co 10 sekund sprawdza jego status.
6. Po skanie ma pobrać raport PDF i wysłać go e-mailem. Ten etap wymaga jeszcze poprawki, patrz [Znane ograniczenia](#znane-ograniczenia).
7. Tunel zostaje zamknięty.

## Struktura repozytorium

```text
BSO-scanning/
├── Linux/
│   ├── tunel.sh          # tunel VPN, środowisko Pythona, uruchomienie skanu
│   └── skan.py           # komunikacja z GVM
└── Windows/
    ├── tunel.bat         # odpowiednik tunel.sh
    ├── wg0.conf          # konfiguracja klienta WireGuard
    ├── requirements.txt  # zależności Pythona
    └── skan.py           # ten sam kod co w Linux/skan.py
```

## Wymagania

**Po stronie serwera**

- serwer WireGuard z dodanym kluczem publicznym klienta,
- GVM/OpenVAS dostępny przez tunel, z usługą `gvmd` nasłuchującą po TLS na porcie 9390 i obsługą protokołu GMP 22.7,
- konto GVM z prawem do tworzenia i uruchamiania zadań,
- konfiguracja skanu *Full and fast* w GVM.

**Linux**

- dystrybucja z menedżerem pakietów `apt`,
- uprawnienia roota.

Pozostałe pakiety instaluje `tunel.sh`.

**Windows**

- uprawnienia administratora,
- Python 3.10 lub nowszy, dostępny w `PATH`,
- Microsoft C++ Build Tools, ponieważ pakiet `netifaces` nie ma gotowych plików binarnych dla tych wersji Pythona i jest kompilowany podczas instalacji.

## Konfiguracja

Przed pierwszym uruchomieniem wpisz własne dane. Plik `skan.py` istnieje w dwóch kopiach, więc zmieniaj tę, której używasz.

| Ustawienie | Linux | Windows |
| --- | --- | --- |
| Klucz prywatny klienta, adres i klucz publiczny serwera VPN | początek `tunel.sh` | `wg0.conf` |
| Adres klienta w tunelu | sekcja `[Interface]` w `tunel.sh` | `wg0.conf` |
| Adres skanowanego komputera | `target_ip` w `main()` | `target_ip` w `main()` |
| Adres, login i hasło GVM | `connect_to_gvm()` | `connect_to_gvm()` |
| Serwer SMTP, nadawca i hasło | `send_email_with_report()` | `send_email_with_report()` |
| Odbiorca raportu | koniec `create_and_start_scan()` | koniec `create_and_start_scan()` |
| Limit czasu skanu (domyślnie 600 s) | `wait_for_task_completion()` | `wait_for_task_completion()` |

Adres klienta w tunelu i `target_ip` muszą być takie same.

Każdy klient powinien mieć własną parę kluczy WireGuard:

```bash
umask 077
wg genkey | tee client.key | wg pubkey > client.pub
```

Zawartość `client.key` wpisz w konfiguracji klienta, a `client.pub` dodaj na serwerze VPN. Kluczy prywatnych i haseł nie umieszczaj w repozytorium.

## Uruchomienie

### Linux

Skrypt szuka `skan.py` w bieżącym katalogu, dlatego uruchom go z katalogu `Linux`:

```bash
git clone https://github.com/ArturBrogowicz/BSO-scanning.git
cd BSO-scanning/Linux
sudo bash tunel.sh
```

### Windows

1. Pobierz repozytorium i uzupełnij `Windows\wg0.conf` oraz `Windows\skan.py`.
2. Kliknij `Windows\tunel.bat` prawym przyciskiem myszy i wybierz **Uruchom jako administrator**.

## Zanim uruchomisz

- **Skanuj tylko komputery, które należą do Ciebie lub na których skanowanie masz zgodę.**
- `skan.py` zatrzymuje **wszystkie** aktywne zadania widoczne dla użytego konta GVM, także te uruchomione przez inne osoby.
- Skrypt próbuje usunąć z GVM cele `AutoTarget-…` starsze niż jeden dzień.
- `tunel.sh` nadpisuje istniejący plik `/etc/wireguard/wg0.conf`.
- Podczas działania skryptu cały ruch IPv4 komputera przechodzi przez VPN (`AllowedIPs = 0.0.0.0/0`).

## Znane ograniczenia

- **Raport PDF nie jest zapisywany ani wysyłany.** `skan.py` szuka identyfikatora raportu i treści PDF w innych miejscach odpowiedzi XML, niż podaje je GMP. Wynik skanu można odczytać w panelu WWW GVM.
- Skrypt czeka na wynik 10 minut. Skan wszystkich portów TCP może trwać dłużej. Po tym czasie skrypt kończy pracę i zamyka tunel, a serwer traci dostęp do skanowanego komputera.
- Używany jest pierwszy skaner z listy zwróconej przez GVM. Lista jest domyślnie sortowana po nazwie, więc może to być skaner *CVE* zamiast *OpenVAS Default*.
- Komunikat „Uwierzytelniono poprawnie” pojawia się także po podaniu błędnego hasła, bo skrypt nie sprawdza statusu odpowiedzi serwera.
- Certyfikat TLS serwera GVM nie jest weryfikowany.

## Technologie

[WireGuard](https://www.wireguard.com/) · [Greenbone Community Edition (GVM/OpenVAS)](https://greenbone.github.io/docs/latest/) · [python-gvm](https://github.com/greenbone/python-gvm) · Python · Bash · Batch
