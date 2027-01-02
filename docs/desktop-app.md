# Idea: a desktop app for test-and-patch

> This is a design note, not a feature yet. It records an idea so it is not lost, and marks clearly what is safe to build and what needs its own scoping.

Today Centinel is a terminal tool. You run it in a folder and it audits what is there. The idea here is a desktop app, in the spirit of a coding agent's own window, that lowers the one hard step: **getting the project into a state where the agents can really try a flaw and really check a patch.**

It is for people testing code they own or are authorized to test: their own services, a client's with a contract, a lab.

## The flow

1. **Describe it.** You start with a prompt, the way you would open a coding agent. You tell the model what the project is: the languages, how it runs, where it keeps data, what talks to what. You point it at the repository.
2. **It proposes a setup.** From that description and from reading the code, the app works out how to stand the project up in isolation: which services, which database, what seed data, how to reach it. It shows you this plan and you correct it before anything runs.
3. **It stands it up, isolated.** The project runs in a sandbox with no network out and nothing of yours mounted, built only from what you approved.
4. **The agents swarm.** The same agents as today read the code, follow trails between files, and doubt each other, now with a running copy to observe.
5. **You get the report**, plus whatever the environment setup itself produced (the compose file, the seed), so the next run is one click.

## What is safe to build now

- **The prompt-to-setup step.** Turning a description and a repository into a proposed, reviewable environment (a compose file, a seed, a way in) is ordinary devtooling and the most valuable part: it is the step people skip today.
- **The isolation.** One sandbox per run, no network out, explicit inputs, a log of everything, destroyed at the end. This should exist before anything else, because everything else depends on it.
- **The window.** A local app over today's engine: the prompt, the plan you approve, the crows and the agent lines, the report. No new analysis, just a friendlier front door.
- **Everything the terminal already does**, shown in a window instead of a shell.

## What needs its own scoping first

The step where an agent **actively attacks the running copy and then re-attacks the patch** is the valuable core, and also the part to design carefully and on its own. It means running adversarial actions against software, which has to be strictly limited to targets the user owns or is authorized to test, fully contained, opt-in, and logged. We stopped short of specifying it here on purpose: it deserves its own note, with the authorization model and the containment worked out first, rather than being sketched in passing.

A safe first version of "proof" that does **not** need offensive execution: for a fix, run the project's **own** test suite before and after the patch in the sandbox, and keep the patch only if the tests still pass. That already turns "the model says this is fixed" into "the tests agree," and it is a clean stepping stone toward the fuller idea.

## Why it could matter

Our own evaluation shows the model alone already finds a lot. What it does not give you is proof you can repeat. An app that makes the setup trivial, and then checks each patch against the project's own tests in a contained copy, is a believable way to add that — and the part people would actually share.
