# IpGuard (by frost)

**IpGuard** — замок и анти-утечка (fail-closed) для Windows 10/11, который не даёт выбранным программам, сайтам и ИИ-клиентам выходить в сеть, пока ваш внешний IP не совпадает с разрешённым IP вашего VPN/VPS.

---

## Скачать готовую сборку (Windows 10/11 x64)

- **[Скачать последний релиз (IpGuard-v1.0.0-win-x64.zip)](https://github.com/donatefrost-cell/IpGuard/releases/latest)**
- Сборка полностью автономная (self-contained): устанавливать `.NET Runtime` не требуется.

---

## Возможности

- **Контроль запуска и фонового трафика приложений** — перехват запуска через Windows IFEO и блокировка сети через Windows Firewall (fail-closed), автоопределение `Telegram Desktop`, `Claude`, `ChatGPT`, `Codex`, автоматическое перекрытие трафика при сворачивании в трей, смене сети или выходе из сна.
- **Защита сайтов в браузере** — локальный PAC-прокси в паре с fail-closed `hosts`, готовые пакеты доменов (`Claude`, `ChatGPT`, `Gemini`, `Perplexity`) и пользовательские папки/домены без поломки локальных инструментов и API.
- **Изоляция часового пояса, локали, гео и WebRTC** — подмена часового пояса на уровне процесса (`TZ` + собственный ICU `windowsZones.res`) без изменения системного времени Windows.
- **Защита окна VPN-клиента** — подтверждение по PIN-коду и настраиваемая задержка перед отключением или сменой сервера без постоянной нагрузки на систему в простое.
- **Защита настроек и автозапуск** — изменение правил, добавление IP и выход из программы защищены PIN-кодом; приложение оптимизировано под слабые ПК и не спамит уведомлениями.

---

## Быстрый старт (для пользователей)

1. Скачайте [`IpGuard-v1.0.0-win-x64.zip`](https://github.com/donatefrost-cell/IpGuard/releases/latest) и распакуйте архив в любую удобную папку.
2. Запустите `Запустить IpGuard.bat` (или `app\IpGuard.exe`).
3. Подтвердите запрос UAC (права администратора нужны для IFEO-перехвата и правил Windows Firewall).
4. Подключитесь к нужному VPN-серверу.
5. Нажмите **«Задать код и включить защиту»**, придумайте PIN-код (от 4 символов) и в один клик сохраните текущий внешний IP как разрешённый.

---

## Сборка из исходников

### Требования
- Windows 10/11 x64 (`10.0.19041.0` или новее)
- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)

### Тесты и публикация

```powershell
dotnet test IpGuard.sln -c Release

dotnet publish src/IpGuard/IpGuard.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=none -p:DebugSymbols=false -o app
```

---

## Важные заметки

- **Windows Defender / SmartScreen:** при первом запуске нового `.exe` Windows Defender или SmartScreen может показать предупреждение или дополнительно проверять файл. При необходимости добавьте папку `app` в исключения Защитника Windows.
- **Аварийное снятие блокировок:** если нужно срочно снять все правила файрвола, перехват запуска и proxy/hosts-блокировки, запустите `Снять все блокировки.bat` (или `app\IpGuard.exe --emergency-unlock`).
- **Для пользователей WSL2:** при включении/выключении локального PAC-прокси Windows уведомляет WSL об изменении прокси (*«В узле обнаружено изменение HTTP-прокси»*). Чтобы отключить это уведомление, добавьте в `%USERPROFILE%\.wslconfig`:
  ```ini
  [wsl2]
  autoProxy=false
  ```

---

## Лицензия

[MIT](LICENSE)
