# Start here: Task 4, SBOM Vulnerability Triage Tool

This is all you need for your certificate. `README.md` describes the full version. It is optional, for those who want to do more.

## Steps

1. **Learn one word.** An SBOM is a list of all parts inside a program, like the ingredients on a packet. Open sboms/booking-web.cdx.json and find the names and versions.
2. **Read two lists.** Write a Python script that prints all parts with their versions for booking-web and booking-api.
3. **Read the warnings.** advisories/opa-feed.json has known security holes: which part and which versions. Load it.
4. **Compare versions.** Write a function that knows that 1.10.0 is newer than 1.9.3. Test it with six pairs.
5. **Find the holes.** Which parts of the two programs have a hole? Print the program, part, version, warning and the repaired version.
6. **Put them in order.** First: holes that are already used in attacks (advisories/exploited.csv). Then: programs that can be reached from the internet (assets.csv).
7. **Choose the first five.** Table: what to update, to which version, who must do it, and until when.
8. **Explain it.** One page for a manager who is not technical. What is the danger, and what do you ask for?

## What you submit

- One public GitHub link with the script, the six tests, the table and the one-page text

Write this title at the top of your work: **Task 4: SBOM Vulnerability Triage Tool**

Paste one link that opens without signing in into Task 4 on your Torodo dashboard. More links go into the note for your reviewer.

## What your reviewer looks for

- 1.10.0 counts as newer than 1.9.3.
- Each hole in the table fits the version of the part.
- The order follows the two rules.
- The text can be understood without technical words.
