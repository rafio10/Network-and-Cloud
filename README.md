\# 🛡️ Progetto: Mitigazione DDoS in Infrastrutture SDN/OpenFlow



\## 📝 Contesto e Obiettivo



Questo progetto, sviluppato per il corso di \*\*Network and Cloud Infrastructure\*\*, mira a implementare un sistema di \*\*Software Defined Networking (SDN)\*\* con funzionalità di \*\*rilevamento e mitigazione di attacchi Distributed Denial of Service (DDoS)\*\* basate sul throughput.



Utilizzando il framework \*\*Ryu\*\* e il protocollo \*\*OpenFlow v1.3\*\*, è stato creato un controller centralizzato in grado di monitorare il traffico e applicare azioni di blocco dinamico delle porte in caso di traffico eccessivo.



\* \*\*Ambiente di Simulazione:\*\* Mininet con OpenVSwitch.

\* \*\*Controller:\*\* Ryu Framework in Python.



---



\## 🛠️ Architettura e Strumenti



| Strumento / Componente | Descrizione |

| :--- | :--- |

| \[cite\_start]\*\*Mininet\*\* \[cite: 55] | Utilizzato per simulare la topologia di rete (Host, Switches) e i collegamenti. |

| \[cite\_start]\*\*OpenVSwitch (OVS)\*\* \[cite: 55] | Fornisce il protocollo per gestire la rete simulata e opera come OpenFlow Switch. |

| \[cite\_start]\*\*Ryu Controller\*\* \[cite: 269] | Framework Python per lo sviluppo dell'applicazione SDN. Implementa la logica del Control Plane. |

| \[cite\_start]\*\*OpenFlow v1.3\*\* \[cite: 271] | Protocollo utilizzato per la comunicazione tra il Controller Ryu e gli switch OVS. |

| \[cite\_start]\*\*Wireshark / iPerf\*\* \[cite: 292, 294] | Strumenti utilizzati per generare traffico, misurare il throughput, e analizzare i pacchetti (e.g., ritrasmissioni TCP). |



---



\## 📈 Scenari e Risultati Principali



Il progetto si è concentrato sulla validazione di tre meccanismi chiave:



\### 1. Rilevamento (Secondo Scenario)



\* \[cite\_start]\*\*Implementazione:\*\* Aggiunta di un meccanismo di \*\*monitoraggio e allarme\*\* (`handle\_port\_stats\_reply`) basato sull'evento `EventOFPPortStatsReply`\[cite: 398, 451].

\* \[cite\_start]\*\*Logica:\*\* Il controller calcola il \*\*throughput\*\* di RX e TX e confronta il valore con una soglia fissa (inizialmente 1.000.000 bps)\[cite: 395, 456].

\* \[cite\_start]\*\*Risultato:\*\* Durante la simulazione di un attacco DDoS, l'\*\*ALARM\*\* si attiva per le porte coinvolte nell'attacco (e.g., `ALARM=1`)\[cite: 457, 459].



\### 2. Mitigazione (Terzo Scenario)



\* \[cite\_start]\*\*Funzioni chiave:\*\* Sono state implementate le funzioni `block\_traffic` e `unblock\_traffic`\[cite: 506, 561].

\* \*\*Meccanismo di Blocco:\*\*

&nbsp;   \* \[cite\_start]Viene installata una \*\*regola di flusso OpenFlow\*\* con alta priorità (`priority=2000`)\[cite: 556, 544].

&nbsp;   \* \[cite\_start]L'azione associata è \*\*vuota\*\* (`actions = \[]`), bloccando di fatto il traffico in entrata sulla porta specifica\[cite: 539, 553].

\* \[cite\_start]\*\*Risultato:\*\* Il traffico (attacco) viene bloccato e riattivato ciclicamente, dimostrando la reattività del sistema\[cite: 568, 569, 591, 594, 603, 621].



\### 3. Precisione del Blocco (Quarto Scenario)



\* \[cite\_start]\*\*Test:\*\* La topologia è stata modificata per includere un Host aggiuntivo (\*\*H4\*\*) collegato allo \*\*stesso switch\*\* dell'attaccante (\*\*H1\*\*)\[cite: 629].

\* \[cite\_start]\*\*Risultato:\*\* Il sistema ha dimostrato di agire \*\*selettivamente\*\* bloccando il traffico dell'attaccante (UDP) ma lasciando fluire il traffico legittimo (TCP) proveniente da H4\[cite: 630, 737, 738].



\### 4. Adattamento Dinamico della Soglia (Quarto Capitolo)



\* \[cite\_start]\*\*Implementazione:\*\* Il controller (`AdaptiveThresholdController`) è stato esteso per regolare la soglia di throughput dinamicamente\[cite: 794, 795, 803].

\* \[cite\_start]\*\*Formula:\*\* La nuova soglia è calcolata utilizzando la \*\*media e la deviazione standard\*\* del throughput su una finestra temporale scorrevole: `new\_threshold = mean + (2 \* standard\_deviation)`\[cite: 799, 801].

\* \[cite\_start]\*\*Vantaggi:\*\* Migliora l'adattabilità e la robustezza, riducendo i falsi positivi in caso di picchi di traffico legittimi\[cite: 856, 857, 862].

