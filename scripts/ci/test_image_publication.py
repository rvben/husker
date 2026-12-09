"""Check the publication contract between the binary and image workflows."""

import unittest
from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"


def workflow(name):
    return yaml.load((WORKFLOWS / name).read_text(), Loader=yaml.BaseLoader)


class ImagePublication(unittest.TestCase):
    def test_only_published_binary_releases_start_images(self):
        images = workflow("build-images.yml")
        self.assertNotIn(
            "workflow_run",
            images["on"],
            "Release rehearsals also complete successfully",
        )
        release = workflow("release.yml")["jobs"]
        (publisher,) = (
            s
            for s in release["release"]["steps"]
            if s.get("uses", "").startswith("softprops/action-gh-release@")
        )
        self.assertEqual(publisher["if"], "${{ inputs.dry_run != true }}")
        self.assertEqual(
            release["release"]["outputs"]["published"],
            "${{ steps." + publisher["id"] + ".outcome == 'success' }}",
        )
        (caller,) = (
            job
            for job in release.values()
            if job.get("uses") == "./.github/workflows/build-images.yml"
        )
        self.assertEqual(set(caller["needs"]), {"release", "attest-release", "update-homebrew"})
        self.assertEqual(caller["if"], "${{ needs.release.outputs.published == 'true' }}")
        self.assertEqual(caller["with"]["dry_run"], "false")
        self.assertEqual(images["on"]["workflow_call"]["inputs"]["dry_run"]["type"], "boolean")

    def test_images_use_the_release_commit_and_only_image_artifacts(self):
        jobs = workflow("build-images.yml")["jobs"]
        for job in ("build", "publish"):
            (checkout,) = (
                s for s in jobs[job]["steps"] if s.get("uses", "").startswith("actions/checkout@")
            )
            self.assertEqual(checkout["with"].get("ref", "${{ github.sha }}"), "${{ github.sha }}")
        steps = jobs["publish"]["steps"]
        (download,) = (
            s for s in steps if s.get("uses", "").startswith("actions/download-artifact@")
        )
        self.assertEqual(download["with"]["pattern"], "images-*")
        (create,) = (
            s for s in steps if s.get("uses", "").startswith("softprops/action-gh-release@")
        )
        # GITHUB_TOKEN cannot create a tag on a commit whose workflow files
        # differ from the default branch's, which a release commit's do once
        # main moves on with a workflow change. Tag main's head instead; the
        # body still names the build commit.
        self.assertEqual(create["with"]["target_commitish"], "main")
        self.assertIn("Built from `${{ github.sha }}`", create["with"]["body"])

    def test_standalone_image_runs_keep_their_publish_controls(self):
        images = workflow("build-images.yml")
        triggers = images["on"]
        self.assertEqual(triggers["workflow_dispatch"]["inputs"]["dry_run"]["default"], "true")
        self.assertTrue(triggers["schedule"])
        publish = images["jobs"]["publish"]
        self.assertEqual(publish["needs"], "build")
        (create,) = (
            s
            for s in publish["steps"]
            if s.get("uses", "").startswith("softprops/action-gh-release@")
        )
        self.assertEqual(create["if"], "${{ inputs.dry_run != true }}")


if __name__ == "__main__":
    unittest.main()
