## #1 headers for long expiration for main index.html, robots.txt

- **ID:** 1
- **Last Update:** 9 December 2026, 11:04 AM
- **Tags:** none

----

## #3 Check out cargo-machete

- **ID:** 3
- **Last Update:** 9 December 2026, 11:04 AM
- **Tags:** none

# check out cargo-machete

Examine `cargo-machete` for making sure that we don't have unused dependencies

----

## #6 Code Review

- **ID:** 6
- **Last Update:** 9 December 2026, 11:04 AM
- **Tags:** none

# Review code

Act as a skeptical senior engineer who is a meticulous code reviewer.
Review this code for: 

- Code quality problems
- Best practice violations
- General mistakes
- Logic correctness and edge case handling
- Security vulnerabilities and data validation
- Performance implications and resource usage
- Code style and maintainability standards
- Error handling and logging
- Test coverage and quality
- Documentation and comments

Write your findings to a Notes/review-{Next Number}.md, where `Next Number` is the next number past the last review, or `1` if no reviews have been done so far.

----

## #12 Fix problems found in Notes/review-13.md

- **ID:** 12
- **Last Update:** 9 December 2026, 11:04 AM
- **Tags:** none

Please read through Notes/review-13.md and figure out what order to implement the fixes to the problems in that file, and carefully plan how to fix them. ask me any clarifying questions, or for important decisions. then fix the issues, and write what you did in Notes/review-13-notes.md

----

## #57 Fix INFO reject bug

- **ID:** 57
- **Last Update:** 28 December 2026, 10:55 AM
- **Tags:** none

I set this up to work with a web application, including setting up the cloudflare tunnel, and it worked up until I tried to POST a form. Then, evidently, the browser did an INFO request, which failed with a 403 forbidden code. I have the logs from cloudflare (as CSV):

Timestamp,Level,Event Type,Replica ID,Log Connector ID,Hostname,Message,Extra Fields
"2026-12-28T02:20:42Z","info","http","1f388a11-dc22-4ccf-aa3c-39ba41705c11","1f388a11-dc22-4ccf-aa3c-39ba41705c11","abox","403 Forbidden","{""originService"":""http://127.0.0.1:9091""}"
"2026-12-28T02:20:42Z","info","http","1f388a11-dc22-4ccf-aa3c-39ba41705c11","1f388a11-dc22-4ccf-aa3c-39ba41705c11","abox","POST https://links.cls.cloud/links HTTP/1.1","{""path"":""/links"",""originService"":""http://127.0.0.1:9091"",""host"":""links.cls.cloud""}"

The "Network" tab in the browser seemed to indicate that the X-WSB-Edge-Auth header was sent with the INFO request.

----

## #59 Add a version

- **ID:** 59
- **Last Update:** 30 December 2026, 7:20 AM
- **Tags:** none

That I can increment for new releases. There should be a 'version' command that shows it

----

## #64 Document how to write a service to work with this

- **ID:** 64
- **Last Update:** 30 December 2026, 7:43 AM
- **Tags:** none

Please add a section to the README.md that details how to write an app that will work with this program. In particular, the recent issue with the link-saver code (see Notes/History.md) give indication of what needs to be described. Add anything else that is pertinent.
