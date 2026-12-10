# Mini CTF : 5 challenges de hacking dans le navigateur

Un petit CTF (Capture The Flag) jouable directement dans le navigateur. Cinq épreuves de difficulté croissante, chacune avec ses outils intégrés, ses indices et son flag. À la fin, un certificat PNG à partager.

- 100 % statique : HTML, CSS et JavaScript. Pas de serveur, pas de dépendance, aucune requête vers un autre site.
- Score, chrono et classement stockés dans le navigateur (localStorage). Rien n'est envoyé.
- Les flags sont vérifiés par empreinte SHA-256 : lire `assets/app.js` ne donne pas les réponses.
- Français et anglais (bouton FR/EN, ou `#en` à la fin de l'adresse).

## Les épreuves

| # | Catégorie | Épreuve | Points | Ce qu'on apprend |
|---|---|---|---|---|
| 1 | Web | Intranet oublié | 100 | Lire le code source, modifier un cookie de session non signé (Base64 + JSON) |
| 2 | Crypto | Message intercepté | 150 | Base64, XOR à un octet (force brute), ROT13 |
| 3 | Stégano | Coucher de soleil | 200 | Métadonnées PNG, stéganographie LSB (plans de bits) |
| 4 | Forensics | Fuite à la compta | 250 | Lire une capture réseau, repérer un script malveillant, exfiltration par DNS |
| 5 | Reverse | Générateur de licence | 300 | Lire du JavaScript minifié, inverser XOR, rotation de bits et addition |

Chaque épreuve a 3 indices qui coûtent 10 %, 20 % puis 40 % de ses points. Score maximum : 1 000.

Outils intégrés : un mini navigateur pour l'épreuve web, un atelier de décodage façon CyberChef (Base64, hex, XOR, force brute XOR, ROT-N…), un visualiseur de plans de bits avec lecture des métadonnées PNG, une visionneuse de paquets façon Wireshark (avec filtres `dns`, `http`, `ip.addr==…`, `dns.qry.name contains …`) et un testeur de clé de licence. Les fichiers (`capture.pcap`, `sunset.png`…) se téléchargent aussi pour les outils habituels.

## Les fichiers

| Fichier | À quoi il sert |
|---|---|
| `index.html` | La page |
| `config.js` | **Le seul fichier à modifier** : adresse du site, liens Gumroad |
| `assets/app.js` | Le jeu : épreuves, indices, score, classement, certificat |
| `assets/tools.js` | SHA-256, atelier de décodage, lecture PCAP et PNG |
| `assets/i18n.js` | Tous les textes en français et en anglais |
| `assets/style.css` | Le design |
| `chall/` | Les fichiers des épreuves (intranet, message, image, capture réseau, code à désassembler) |
| `og-image.png` | L'image qui s'affiche quand on partage le lien |

## Mettre en ligne sur GitHub Pages (gratuit)

1. Sur GitHub, clique sur **New repository**. Nom : `mini-ctf`. Coche **Public**. Clique sur **Create repository**.
2. Clique sur **uploading an existing file**. Glisse **le contenu** de ce dossier (pas le dossier lui-même : `index.html` doit être tout en haut, à côté du dossier `chall`). Clique sur **Commit changes**.
3. Va dans **Settings**, puis **Pages**. Choisis **Deploy from a branch**, branche **main**, dossier **/ (root)**. Clique sur **Save**.
4. Attends 1 à 2 minutes. Le CTF est en ligne sur `https://safaa60.github.io/mini-ctf/`.

Si tu choisis un autre nom de repo, change aussi l'adresse dans `config.js` et dans la ligne `og:image` de `index.html`.

Le site doit être ouvert par une adresse web (GitHub Pages, ou `python3 -m http.server` en local). En double-cliquant sur `index.html`, le navigateur bloque la lecture de l'image et de la capture réseau.

## Anti-triche (raisonnable)

Les flags ne sont écrits en clair nulle part : le site ne contient que leur empreinte SHA-256 salée. Chaque flag est caché dans son épreuve sous une forme qu'il faut décoder (XOR, pixels, hexadécimal dans des noms de domaine, tableau à inverser). Comme tout se passe dans le navigateur, quelqu'un de motivé peut toujours modifier son score dans le localStorage : le classement est un jeu, pas une compétition officielle.

## Licence

MIT. Fais-en ce que tu veux.
