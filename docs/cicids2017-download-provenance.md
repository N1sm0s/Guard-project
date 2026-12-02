# CIC-IDS2017: происхождение скачанного архива (03.12.2026)

Файл: `data/raw/cicids2017/MachineLearningCSV.zip` (папка `data/` в `.gitignore`, в репозиторий не попадает).

- Источник: зеркало Hugging Face, репозиторий `bencorn/CICIDS2017`, путь `csvs/MachineLearningCSV.zip`. Неофициальная копия. Официальный UNB требует регистрационную форму.
- Размер: 235 102 953 байт.
- SHA-256: `c3f26274b36c837ccf28ffd2dbf4582941c30b3ee70a635c6e5b2f87c4727928` (совпадает с LFS-указателем репозитория зеркала).
- MD5 из стороннего проекта: `4f83860afbf29cac8163854095bf6cf7`. Не сверен с UNB, поэтому подтверждением не считается.
- Проверка архива: `zipfile.testzip()` без ошибок (CRC в порядке). Распаковки пока не было.

Состав (посуточные CSV, `MachineLearningCVE/`):

| Файл | Дата | В реестре holdout |
|---|---|---|
| Monday-WorkingHours | понедельник | нет |
| Tuesday-WorkingHours | вторник | нет |
| Wednesday-workingHours | среда | нет |
| Thursday-WorkingHours-Morning-WebAttacks | четверг | да (`cic-ids2017-thursday`) |
| Thursday-WorkingHours-Afternoon-Infilteration | четверг | да (`cic-ids2017-thursday`) |
| Friday-WorkingHours-Morning | пятница | нет |
| Friday-WorkingHours-Afternoon-PortScan | пятница | нет |
| Friday-WorkingHours-Afternoon-DDos | пятница | нет |

Ограничение: файлы четверга уже использованы как независимые тесты. Их нельзя использовать для новой регистрации оценки, это контролирует `integrityguard/holdout_registry.py`. Понедельник, вторник, среда и пятница свободны, но их нужно зарегистрировать до обучения, по правилам pre-registration.
