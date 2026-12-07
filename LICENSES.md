# Licenses

- The original Rust SDK code from the Keychat crate uses the [MIT License](LICENSE).
- The imported transport and retained tests derive from lnd-rs and use
  [Apache License 2.0](LICENSE-LND-RS).
- The embedded protobuf descriptor sets and their LND schema declarations
  retain the [LND MIT license](licenses/LND-MIT.txt). Permission data is
  generated from the pinned Lightning Terminal permissions module under its
  [MIT license](licenses/Lightning-Terminal-MIT.txt).
- The [Lightning Node Connect MIT license](licenses/Lightning-Node-Connect-MIT.txt)
  covers the upstream Go reference and module metadata reused by the
  reproduction tools.
- The repository-only Go generators and their shell launcher
  (`tools/cataloggen/{wallet,full}/main.go` and
  `tools/regenerate-catalogs.sh`) use
  [AGPL-3.0-only](tools/cataloggen/LICENSE). The generator license is separate
  from the Rust package and its input and output data licenses.

## BIP39 English word list

`resources/aezeed_words_english.txt` contains the 2,048 English words from
[BIP39](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt).
The BIP39 authors are Marek Palatinus, Pavol Rusnak, Aaron Voisine, and
Sean Bowe. [BIP39 declares the MIT license](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki).
The file SHA-256 is
`2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`.

> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all
> copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
> SOFTWARE.
