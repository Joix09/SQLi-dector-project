# Ethical considerations (paragraph for the paper, Section 2.10)

All attacks in this project are executed only against applications that I built myself, running
inside an isolated Docker network that has no internet access and no published ports. No real
systems, third-party websites or real personal data are involved; the database contains only
generated test data, including fake payment card numbers from public test ranges. The attack traffic
is produced with the public, widely used tool sqlmap, and no new attack tools are developed. The
deliberately vulnerable build exists only to measure defences and is clearly marked as insecure in
the code and documentation. The goal of the work is to improve the protection of web applications
against SQL injection.
