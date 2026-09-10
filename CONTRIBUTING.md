# Becoming a contributor

For D. Sharan Tej and S. Shreyas. Takes about ten minutes.

---

## Branch rules

`main` is protected. Nobody pushes to it directly, and every pull request
needs one approving review before it can be merged. Force pushes and branch
deletion are blocked. Approvals are dismissed if the branch changes after
the review, so a fresh review is needed after a fresh commit.

---

## The one thing to understand first

GitHub's contributors list counts **who wrote a commit** that is on the
`main` branch. It does not count:

- having access to the repository
- clicking the merge button on someone else's pull request
- being named in the README or the paper

So to appear, each of you needs at least one commit **authored by you**
merged into `main`. That is what these steps do.

---

## Before you start

You both already have write access, so there is nothing to request.

| Name | GitHub account |
|---|---|
| D. Sharan Tej | `sharantej77-tech` |
| S. Shreyas | `shreyass093-ctrl` |

Install [Git](https://git-scm.com/downloads) if you do not have it.

### Get the email right

This is the step that usually goes wrong. If the email on your commit does
not match an email on your GitHub account, the commit shows up as written by
a stranger and does not count.

1. Open GitHub, then Settings, then Emails.
2. If "Keep my email addresses private" is ticked, copy the address shown
   there. It looks like `12345678+yourusername@users.noreply.github.com`.
3. If it is not ticked, use the email you signed up with.

Use that exact address in step 2 below.

---

## Steps

### 1. Get a copy of the project

    git clone https://github.com/akneerudh/Blockmedchain.git
    cd Blockmedchain

### 2. Tell Git who you are, for this project only

Replace both values with your own. The email is the one from above.

    git config user.name "D. Sharan Tej"
    git config user.email "sharantej77-tech@users.noreply.github.com"

Check it saved:

    git config user.email

### 3. Start a branch

Use your own name so the two of you do not collide.

    git checkout -b add-sharan-tej

### 4. Make a real change

Write a short note on what you worked on. Create a file at
`docs/team/sharan-tej.md`, using your own name in the filename, with
something like:

    # D. Sharan Tej

    ## What I worked on

    - (a part of the project you built or tested)
    - (another one)

    ## What I would do next

    - (one thing you think the project still needs)

Keep it honest and short. A per-person contribution note is normal for a
group project and the examiners may ask for it, so this is a real change
rather than an empty one.

Each of you creates a separate file, so your changes cannot conflict.

### 5. Commit it

    git add docs/team/sharan-tej.md
    git commit -m "Add contribution notes for Sharan Tej"

Confirm your name is on it:

    git log -1 --format="%an <%ae>"

If that shows the wrong email, redo step 2 and then run:

    git commit --amend --reset-author --no-edit

### 6. Push

    git push -u origin add-sharan-tej

Git prints a link. Open it.

### 7. Open the pull request

- Base branch: `main`
- Give it a title, for example "Add contribution notes for Sharan Tej"
- Click **Create pull request**

### 8. Send it to Anirudh, do not merge it

The merge button will be greyed out, saying a review is required. That is
expected. `main` is a protected branch, so nothing reaches it without one
approval.

- Send him the pull request link, or add him as a reviewer from the
  Reviewers box on the right of the page.
- He merges with **Squash and merge**, which keeps you as the author.

Being reviewed does not cost you the credit. GitHub records who wrote a
commit separately from who merged it.

---

## Check it worked

Once your pull request is merged, open
https://github.com/akneerudh/Blockmedchain/graphs/contributors

Your account should appear. GitHub caches this page, so allow up to a day
before worrying.

To check straight away, look at the commit itself on the `main` branch. If
your avatar and username are next to it, and your name is not plain grey
text, it is linked to your account and it counts.

---

## Things that quietly break it

- **Wrong email on the commit.** The commit lands, but GitHub cannot tell
  it is yours. Fix with step 5's amend, then `git push --force-with-lease`.
- **Waiting on a greyed out merge button.** It stays that way until
  somebody approves. Nothing on your side unblocks it. Ask for the review.
- **Only committing to a branch.** It has to reach `main`, which happens
  when the pull request is merged in step 8.
- **Faking authorship with `--author`.** Do not. The point is a record of
  who actually did the work.

---

## After the first one

You do not need this guide again. Branch, commit, push, pull request, ask
for a review. Every commit you author that reaches `main` adds to your
count.

Before starting anything new, get the latest code first:

    git checkout main
    git pull
