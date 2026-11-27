# TP 4 – Du CSPM au CWPP : protéger un stockage infonuagique

**420-E05-UC – Veille technologique en cybersécurité** · Évaluation 4 (10 %) · Travail individuel · Microsoft Azure

| | |
|---|---|
| **Nom** | Yaser ELBOUBERRI |
| **Date de réalisation du laboratoire** | 27 novembre 2026 |
| **Date de remise** | 3 décembre 2026 |
| **Environnement** | Abonnement « Azure subscription 1 » (Collège Universel), région Canada Central |
| **Ressources créées** | Groupe `rg-cwpp-yeb`, compte de stockage `cwppyeb` (Standard, LRS), conteneur privé `depot-fournisseurs`, budget `budget-cwpp-yeb` (2 $/mois, alerte courriel à 50 %) |

> **Note sur les heures :** le portail Azure affiche l'heure locale (HNE, UTC−5) et Defender inscrit l'heure UTC. Ainsi, 04:02:54 (portail) = 09:02:54 UTC.

## Table des matières

- [Partie A – Mettre en place la protection](#partie-a--mettre-en-place-la-protection) (Q1, Q2)
- [Partie B – Simuler une menace et détecter l'alerte](#partie-b--simuler-une-menace-et-détecter-lalerte) (Q3 à Q6)
- [Partie C – Faire la veille](#partie-c--faire-la-veille) (Q7 à Q9)
- [Partie D – Comparer et recommander](#partie-d--comparer-et-recommander) (Q10, Q11)
- [Nettoyage](#nettoyage) (Q12)
- [Sources](#sources)

---

## Partie A – Mettre en place la protection

### Q1. Paramètres de Defender for Storage

Defender for Storage a été activé à partir du menu **Microsoft Defender pour le cloud** du compte de stockage `cwppyeb` seulement. Le plan Storage au niveau de l'abonnement est demeuré à « Free » (désactivé). Paramètres finaux :

- **Microsoft Defender for Storage :** activé (On), étendue = **ce compte de stockage seulement**;
- **Analyse des programmes malveillants au chargement** (On-upload malware scanning) : **activée**;
- **Limite mensuelle d'analyse : 1 Go**;
- **Détection des menaces sur les données sensibles :** désactivée (aucune autre option activée).

![Paramètres de Defender for Storage](captures/q1-defender-settings.jpg)
*Figure 1 – Paramètres de Defender for Storage du compte cwppyeb : protection activée, analyse au chargement activée, limite de 1 Go, données sensibles désactivées.*

![Page Defender du compte cwppyeb](captures/q1-defender-overview.jpg)
*Figure 2 – Page Defender du compte cwppyeb : « On – Enabled on storage account », analyse au chargement cochée.*

**Deux difficultés rencontrées et résolues :**

1. **Fournisseur Event Grid non inscrit.** La première activation n'a réussi que partiellement : *« Could not update on-upload malware scanning: Microsoft.EventGrid is not registered »*. L'analyse au chargement utilise une rubrique système Event Grid pour détecter chaque dépôt. J'ai inscrit le fournisseur (`az provider register -n Microsoft.EventGrid`), puis réactivé l'analyse.
2. **Limite de 1 Go refusée par le portail.** Le portail exige une valeur de 10 Go ou plus. Pour respecter la consigne (1 Go), j'ai appliqué les paramètres avec l'API Defender for Storage (`az rest` sur `defenderForStorageSettings`, `capGBPerMonth = 1`), qu'Azure a acceptés. C'est pourquoi l'option « Override subscription-level settings » apparaît activée : elle permet seulement à ce compte d'avoir ses propres paramètres et n'active rien au niveau de l'abonnement.

### Q2. Pourquoi une seule ressource? Et dans une vraie PME?

Dans ce TP, activer la protection sur une seule ressource limite la facturation à un seul compte de stockage (environ 10 $ par mois après l'essai, plus 0,15 $ par Go analysé). Au niveau de l'abonnement, tous les comptes de stockage existants et futurs seraient protégés et facturés automatiquement, y compris ceux d'autres travaux présents dans mon abonnement. Cela rend aussi la vérification simple : on sait exactement quel compte est protégé et on peut tout supprimer d'un coup.

Dans une vraie PME, j'activerais plutôt la protection **au niveau de l'abonnement**, comme Microsoft le recommande : tous les comptes, y compris ceux créés plus tard, sont protégés automatiquement, et on évite d'oublier un compte qui reçoit des fichiers. Pour garder le contrôle des coûts, je fixerais une limite mensuelle d'analyse et j'exclurais les comptes qui ne reçoivent jamais de fichiers externes (journaux, sauvegardes), ce que Defender permet. Une PME de 25 employés a peu de comptes de stockage, donc la facture reste prévisible.

---

## Partie B – Simuler une menace et détecter l'alerte

### B1. Dépôt des fichiers de test

Dans Azure Cloud Shell (Bash, session éphémère sans compte de stockage), j'ai créé le fichier EICAR `facture-fournisseur.txt` (69 octets) et un fichier sain `facture-saine.txt`, puis je les ai téléversés dans le conteneur `depot-fournisseurs` avec `az storage blob upload --auth-mode key`.

![Téléversement du fichier EICAR](captures/b1-upload-eicar.png)
*Figure 3 – Téléversement du fichier EICAR : début à 09:02:51 UTC, blob créé à 09:02:54 UTC.*

![Téléversement du fichier sain](captures/b1-upload-saine.png)
*Figure 4 – Téléversement du fichier sain : blob créé à 09:03:20 UTC.*

### Q3. Résultat de l'analyse (balises d'index)

| Fichier | Malware Scanning scan result | Scan time UTC | Délai après dépôt |
|---|---|---|---|
| `facture-fournisseur.txt` (EICAR) | **Malicious** | 2026-11-27 09:02:55Z | ≈ 1 s |
| `facture-saine.txt` | **No threats found** | 2026-11-27 09:03:21Z | ≈ 1 s |

Le fichier EICAR a été reconnu comme malveillant et le fichier sain comme sans menace. Les deux balises d'index ont été ajoutées automatiquement par Defender environ une seconde après chaque dépôt.

![Balises d'index du fichier EICAR](captures/q3-tags-eicar.jpg)
*Figure 5 – Balises d'index du fichier EICAR : « Malicious », analysé le 2026-11-27 à 09:02:55Z.*

![Balises d'index du fichier sain](captures/q3-tags-saine.jpg)
*Figure 6 – Balises d'index du fichier sain : « No threats found ».*

### Q4. Lecture de l'alerte

| Élément | Votre réponse |
|---|---|
| **Titre de l'alerte** | Malicious blob uploaded to storage account (maliciel détecté : `Virus:DOS/EICAR_Test_File`) |
| **Gravité** | Élevée (High) |
| **Ressource touchée** | Compte de stockage `cwppyeb` (groupe `rg-cwpp-yeb`, Azure subscription 1); blob `https://cwppyeb.blob.core.windows.net/depot-fournisseurs/facture-fournisseur.txt` |
| **Heure de détection** | 27 novembre 2026, 04:02 HNE (portail). Analyse : 09:02:55 UTC; alerte générée : 09:02:56 UTC |
| **Tactique MITRE ATT&CK indiquée** | Mouvement latéral (Lateral Movement) |
| **Actions recommandées par Defender** | 1) Examiner les journaux de la ressource autour de l'heure de l'alerte. 2) Isoler le blob infecté (le déplacer dans un endroit inaccessible) ou le supprimer; envisager la réponse automatisée pour supprimer les blobs malveillants. 3) Si c'est un faux positif, soumettre le fichier à Microsoft. 4) Vérifier qui a accédé au blob, examiner les identifiants utilisés pour le dépôt, bloquer l'entité compromise et envisager la rotation des clés du compte de stockage. |

![Liste des alertes de sécurité](captures/q4-alerts-list.jpg)
*Figure 7 – Liste des alertes de sécurité : alerte High sur cwppyeb.*

![Détails de l'alerte](captures/q4-alert-details.jpg)
*Figure 8 – Détails de l'alerte : description, heure du dépôt (09:02:54Z) et de l'analyse (09:02:55Z).*

![Ressource touchée et tactique MITRE](captures/q4-alert-mitre.jpg)
*Figure 9 – Ressource touchée et tactique MITRE ATT&CK : Lateral Movement.*

![Actions recommandées](captures/q4-alert-actions.jpg)
*Figure 10 – Onglet « Take action » : actions recommandées par Defender.*

### Q5. Délai entre le téléversement et l'alerte

Le blob EICAR a été créé à **09:02:54 UTC**, analysé à **09:02:55 UTC**, et l'alerte a été générée à **09:02:56 UTC** (valeur `timeGeneratedUtc` obtenue avec `az security alert list`). Le délai est donc d'**environ 2 secondes**. Quand j'ai ouvert la page des alertes, environ deux minutes après le dépôt, l'alerte était déjà affichée.

![Horodatage de l'alerte](captures/q5-alert-timestamps.png)
*Figure 11 – Horodatage de l'alerte : début 09:02:55 UTC, générée 09:02:56 UTC.*

Pour une PME, ce délai est **très acceptable**. Une facture déposée par un fournisseur est habituellement ouverte par un employé plusieurs minutes ou heures plus tard; une détection en quelques secondes permet donc de retirer le fichier avant qu'il soit ouvert. Le vrai délai à surveiller est plutôt humain : avec un seul technicien, l'alerte doit lui parvenir automatiquement (avis par courriel) ou le fichier doit être supprimé automatiquement. Microsoft précise aussi que la durée de l'analyse peut varier selon la taille et le type du fichier; l'énoncé parle de quelques minutes à une heure, ce qui resterait acceptable si une réponse automatique est en place.

### B4. Réaction

Le fichier `facture-fournisseur.txt` a été supprimé du conteneur (seul `facture-saine.txt` reste), puis l'état de l'alerte a été changé à **Résolu (Resolved)**.

![Suppression du fichier EICAR](captures/b4-delete-eicar.png)
*Figure 12 – Suppression du fichier EICAR; seul le fichier sain reste dans le conteneur.*

![Alerte résolue](captures/b4-alert-resolved.jpg)
*Figure 13 – Alerte passée à l'état « Resolved ».*

### Q6. Deux autres actions dans une vraie entreprise

1. **Agir auprès du fournisseur.** Le prévenir par un canal connu (téléphone ou courriel habituel, pas en répondant au fichier) que son poste est probablement infecté et lui demander de le nettoyer. En attendant, révoquer ou régénérer son accès au conteneur (jeton SAS ou clés du compte, comme Defender le suggère) et analyser à la demande les autres fichiers qu'il a déposés récemment.
2. **Automatiser la réponse.** Activer la suppression automatique (soft delete) des blobs malveillants offerte par Defender, ou une Logic App / Azure Function déclenchée par Event Grid qui met le fichier en quarantaine dès qu'il est marqué « Malicious ». Configurer aussi les avis par courriel des alertes de gravité élevée pour que le technicien soit averti même s'il n'est pas dans le portail.

---

## Partie C – Faire la veille

### Q7. Technique MITRE ATT&CK

**Technique retenue : T1080 – Taint Shared Content** (Contaminer du contenu partagé), tactique **Mouvement latéral (TA0008)**.

Un attaquant dépose ou modifie un fichier dans un emplacement partagé (lecteur réseau, dépôt de code, stockage infonuagique) pour y cacher du code malveillant. Quand un autre utilisateur ouvre ce fichier, le code s'exécute sur son poste, ce qui permet à l'attaquant de se propager d'une machine à l'autre.

Cette technique correspond au scénario : le poste infecté du fournisseur dépose une fausse facture dans `depot-fournisseurs`, un conteneur partagé que les employés de la PME consultent. Si un employé l'ouvrait, le maliciel passerait du fournisseur à la PME. C'est d'ailleurs la même tactique (Lateral Movement) que celle indiquée dans l'alerte. La technique T1105 – Ingress Tool Transfer (tactique Command and Control) décrit plutôt le transfert d'outils vers un réseau déjà compromis; elle correspond moins bien au dépôt d'un fichier piégé destiné à d'autres utilisateurs.

### Q8. Menace réelle récente

**Source :** CISA et FBI, avis **AA25-141B** « *Threat Actors Deploy LummaC2 Malware to Exfiltrate Sensitive Data from Organizations* », publié le **21 mai 2025** [9].

LummaC2 est un voleur d'informations (infostealer) vendu sur des forums criminels depuis 2022, qui dérobe mots de passe, données d'authentification multifacteur, portefeuilles de cryptomonnaie et renseignements personnels après avoir été installé au moyen de pièces jointes ou de liens d'hameçonnage, de faux CAPTCHA et de faux logiciels populaires. Il vise des organisations de plusieurs secteurs d'infrastructures essentielles aux États-Unis, mais toute entreprise dont un employé ouvre le mauvais fichier peut être touchée. Defender for Storage aurait pu aider en partie : si un fournisseur infecté déposait un fichier LummaC2 connu dans notre conteneur, l'analyse au chargement le signalerait avant qu'un employé l'ouvre, mais il ne voit rien des infections qui passent par le courriel ou par une commande PowerShell exécutée directement sur un poste.

### Q9. Limite d'une détection par signature ou réputation

Une détection par signature ou par réputation **ne reconnaît que ce qui est déjà connu**. Un maliciel nouveau (zero-day) ou simplement modifié (recompilé, obfusqué ou compressé autrement, donc avec un nouveau hachage) peut passer inaperçu tant que les signatures ne sont pas mises à jour. Le fichier EICAR, connu de tous les antivirus, prouve donc que la chaîne de détection fonctionne, mais pas que Defender arrêterait une attaque réelle et ciblée.

Microsoft précise aussi que l'analyse dans un stockage n'exécute pas le fichier (pas d'analyse comportementale) et n'a pas le contexte d'un poste (Mark of the Web, chemin du fichier), ce qui donne plus de faux négatifs que sur un poste de travail [3]. Enfin, un fichier chiffré côté client (par exemple une archive protégée par mot de passe) ne peut pas être analysé.

---

## Partie D – Comparer et recommander

### Q10. Tableau comparatif : Defender for Storage et ClamAV

Solution libre choisie : **ClamAV** (Cisco Talos, licence GPLv2), le moteur antivirus libre le plus proche de la fonction d'analyse des fichiers testée. Les numéros entre crochets renvoient à la liste des [sources](#sources); **[E]** = mon expérimentation.

| Critère | Defender for Storage | ClamAV (solution libre) |
|---|---|---|
| **Ce qui est protégé** | Comptes de stockage Azure : Blob Storage, Azure Files et Data Lake Storage. L'analyse au chargement couvre les blobs (pas Azure Files) [1][3]. | Les fichiers d'un serveur ou d'un poste où il est installé (Linux, Windows, macOS). Conçu surtout pour les passerelles de courriel; ne protège pas un stockage Azure par lui-même [8]. |
| **Fonctions de détection** | Analyse antimaliciel au chargement et à la demande (moteur Microsoft Defender Antivirus), réputation de hachage, surveillance de l'activité (accès suspects, exfiltration, SAS divulgués), alertes reliées à MITRE ATT&CK [1][3]. EICAR détecté en ≈ 2 s [E]. | Signatures (des millions), règles en bytecode, analyse des archives et de nombreux formats. Analyse à l'accès (ClamOnAcc) sous Linux seulement. Aucune surveillance d'activité ni console d'alertes centralisée [8]. |
| **Coût (licence et exploitation)** | 10 $ par compte de stockage par mois + 0,15 $ par Go analysé (prix catalogue affiché dans le portail); essai de 30 jours. Exploitation presque nulle : aucun serveur à payer ou entretenir [4][5][E]. | Licence gratuite (GPLv2). Exploitation : une machine virtuelle ou un conteneur pour héberger le moteur, le stockage des signatures et surtout le temps du technicien [8]. |
| **Effort d'installation et d'entretien** | Quelques clics ou une commande, sans agent; Microsoft met à jour le moteur. Seules embûches vécues : inscrire le fournisseur Event Grid et contourner la limite minimale de 10 Go du portail [E]. | Installer et configurer `clamd` et `freshclam`, suivre les mises à jour, surveiller le serveur, et développer soi-même l'automatisation qui analyse chaque fichier déposé [8]. |
| **Intégration avec Azure** | Native : balises d'index sur chaque blob, alertes dans Defender for Cloud, Event Grid, Logic Apps, Log Analytics et Microsoft Sentinel [3][E]. | Aucune intégration native. Il faut la construire, par exemple Event Grid → Azure Function → conteneur ClamAV qui télécharge puis analyse le blob [8]. |
| **Compétences requises dans l'équipe** | Notions de base d'Azure; savoir lire une alerte et réagir [E]. | Administration Linux, scripts, Azure Functions ou conteneurs, et sécurisation du serveur d'analyse. |

### Q11. Recommandation à la direction

> **Objet : protection des fichiers déposés par nos fournisseurs**
>
> Madame, Monsieur,
>
> Je recommande d'activer Microsoft Defender for Storage, avec l'analyse des maliciels au chargement, sur nos comptes de stockage Azure, en excluant ceux qui ne reçoivent jamais de fichiers externes. Lors de mon essai, un fichier de test malveillant a été détecté en deux secondes : il a été marqué « malveillant » et une alerte de gravité élevée a été créée automatiquement, avec les étapes à suivre.
>
> Cette option convient à notre contexte. Nous n'avons qu'un seul technicien : c'est un service géré, sans serveur à installer, à mettre à jour ou à surveiller. Le coût est prévisible, soit environ 10 $ par compte protégé par mois, plus 0,15 $ par Go analysé, et une limite mensuelle d'analyse plafonne la facture. Enfin, la solution s'intègre directement à Azure, où nos fournisseurs déposent déjà leurs factures chaque semaine.
>
> Une solution libre comme ClamAV n'a aucun coût de licence, mais elle demanderait un serveur et une automatisation à construire et à entretenir, ce qui nous coûterait plus en temps qu'en argent. Je la garde comme complément possible pour analyser des fichiers ailleurs que dans Azure.
>
> Je propose aussi d'activer la suppression automatique des fichiers malveillants et les avis par courriel des alertes.
>
> **Limite :** la détection repose surtout sur des signatures connues. Un maliciel nouveau ou une archive chiffrée pourrait passer inaperçu; la vigilance des employés et de nos fournisseurs demeure essentielle.

---

## Nettoyage

### Q12. Preuve de suppression du groupe de ressources

Le **27 novembre 2026**, le jour même du laboratoire, le groupe de ressources `rg-cwpp-yeb` a été supprimé depuis le portail (*Supprimer le groupe de ressources*, confirmation par le nom). Cette suppression a retiré le compte de stockage `cwppyeb`, la rubrique système Event Grid créée par Defender et le budget.

Vérifications :
- `az group exists -n rg-cwpp-yeb` retourne **false**;
- le plan Storage de l'abonnement est à **Free**;
- la page **Plans Defender** montre tous les plans payants à **Off**. Seul Foundational CSPM, gratuit et activé par défaut, apparaît comme actif.

![Groupe de ressources supprimé](captures/q12-rg-deleted.jpg)
*Figure 14 – Notification « Deleted resource group rg-cwpp-yeb ».*

![Vérification dans Cloud Shell](captures/q12-cli-verification.png)
*Figure 15 – Vérification dans Cloud Shell : groupe inexistant (false), plan Storage « Free ».*

![Plans Defender à Off](captures/q12-plans-cwpp-off.jpg)
*Figure 16 – Plans Defender de l'abonnement : tous les plans CWPP, dont Storage, sont à « Off ».*

![Plans CSPM](captures/q12-plans-cspm.jpg)
*Figure 17 – Section CSPM : Defender CSPM à « Off »; seul Foundational CSPM (gratuit) est actif.*

---

## Sources

Toutes les sources ont été consultées le **27 novembre 2026**.

1. Microsoft Learn. *What is Microsoft Defender for Storage*. <https://learn.microsoft.com/en-us/azure/defender-for-cloud/defender-for-storage-introduction> (mise à jour le 6 août 2026).
2. Microsoft Learn. *On-upload malware scanning in Microsoft Defender for Storage*. <https://learn.microsoft.com/en-us/azure/defender-for-cloud/on-upload-malware-scanning> (mise à jour le 22 septembre 2026).
3. Microsoft Learn. *Introduction to Defender for Storage malware scanning*. <https://learn.microsoft.com/en-us/azure/defender-for-cloud/introduction-malware-scanning> (mise à jour le 22 septembre 2026).
4. Microsoft Azure. *Microsoft Defender for Cloud pricing*. <https://azure.microsoft.com/en-us/pricing/details/defender-for-cloud/>
5. Portail Azure. *Defender for Cloud › Paramètres d'environnement › Plans Defender* (prix catalogue affichés pour l'abonnement).
6. MITRE ATT&CK. *T1080 – Taint Shared Content*. <https://attack.mitre.org/techniques/T1080/> (version 1.6, modifiée le 4 novembre 2026).
7. MITRE ATT&CK. *T1105 – Ingress Tool Transfer*. <https://attack.mitre.org/techniques/T1105/> (version 2.6).
8. ClamAV Documentation. *Introduction*. <https://docs.clamav.net/Introduction.html>
9. CISA et FBI. *AA25-141B – Threat Actors Deploy LummaC2 Malware to Exfiltrate Sensitive Data from Organizations*. <https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-141b> (21 mai 2025).
10. Collège Universel – 420-E05-UC. *Énoncé du TP 4 – Du CSPM au CWPP : protéger un stockage infonuagique*.

**[E]** Expérimentation personnelle dans Azure, 27 novembre 2026.
