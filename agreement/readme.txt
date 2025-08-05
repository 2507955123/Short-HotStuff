This is the code for localhost, which contains the configurations and behaviors of the nodes, allowing you to easily deploy them to multiple hosts or AWS.

This code implements the Agreement protocol of Short-HotStuff.

In Line 19 and Line 22 of the "bft.go" file, you can modify the size of a proposal.

The program runs for 100 views and outputs the total time taken at the end. Based on this result, you can compute the latency and throughput of Short-HotStuff.

How to Run:
Open the "Agreement" folder in the terminal.

For Windows, enter:
"go build -o short-hotstuff.exe"
  
For Linux, enter:
"go build -o short-hotstuff"

Then, an executable file will be will generated.

Run the executable file to simulate the Agreement protocol of Short-HotStuff.

Note:
On each host, we recommend simulating no more than 10 nodes for optimal performance.