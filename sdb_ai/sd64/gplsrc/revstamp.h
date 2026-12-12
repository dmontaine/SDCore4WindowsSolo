/* REVSTAMP.H
 * Revision information
 * Copyright (c) 2007 Ladybridge Systems, All Rights Reserved
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3, or (at your option)
 * any later version.
 * 
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 * 
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software Foundation,
 * Inc., 59 Temple Place - Suite 330, Boston, MA 02111-1307, USA.
 * 
 * START-HISTORY:
 * rev WS2.0-2 11 Dec 26 SD Core Solo for Windows - release string WS2.0-2, a Windows-only bug-fix release (owner, 11 Dec;
 *            RELEASE_1.1 469).  Segment numerics unchanged.
 * rev WS2.0-1 06 Dec 26 SD Core Solo for Windows - release string WS2.0-1 (owner, 6 Dec: "prepare 2.0-1"; Linux
 *            LS2.0-1 d796073).  Segment numerics unchanged.
 * rev WS2.0-0 10 Nov 26 SD Core Solo for Windows - release string WS2.0-0 (owner, 10 Nov, relayed by Linux mail T1000:
 *            both Windows products are 2.0-0 from now on, in their own stamp scheme).  Segment numerics unchanged.
 * rev WS1.2-0 26 Oct 26 SD Core Solo for Windows - release string WS1.2-0 (owner's
 *            instruction; the changelog's WS1.2-0 section).  Segment numerics unchanged.
 * rev WS1.1-3 01 Oct 26 SD Core Solo for Windows - release string WS1.1-3 (owner's
 *            instruction; the changelog's WS1.1-3 section).  Segment numerics unchanged.
 * rev WS1.1-2 30 Sep 26 SD Core Solo for Windows - release string WS1.1-2.
 *            Segment numerics unchanged.
 * rev WS1.1-0 28 Sep 26 SD Core Solo for Windows - release string WS1.1-0
 *            (owner's ruling 37).  Segment numerics unchanged.
 * rev S1.1-0 25 Sep 26 SD Core Solo - release string S1.1-0 (owner's ruling
 *            7, 24 Sep 2026).  Segment numerics unchanged, as before.
 * rev W1.1-0 15 Sep 26 Windows port - release string W1.1-0 (RELEASE_1.1).
 *            Segment numerics MAJOR/MINOR/BUILD left as they were, as W1.0-0
 *            itself shipped them out of step (BUILD 2); they are the segment
 *            identity in sysseg.c, not the release string.
 * rev W1.0-0 18 Aug 26 Windows port - SD release string is W1.0-0
 * rev 1.0-2 see sdsys/changelog
 * rev 1.0-1 Add back PROCREAD PROCWRITE
 * rev 0.9-3 Nov 25 move voc back to dynamic file 
 * rev 0.9-2 Mar 25 add sdpyobj function
 * rev 0.9.1 Mar 25 return to single rev track
 * 31 Dec 23 SD launch - prior history suppressed
 * END-HISTORY
 *
 * START-DESCRIPTION:
 *
 * END-DESCRIPTION
 *
 * START-CODE
 */

/* rev 0.9.1 Mar 25 return to single rev track */
/* N O T E:  Must manually edit REVSTAMP.H in GPL.BP */
/* OR run REVSTAMP in sd to sync this version with   */
/* REVSTAMP.H found in GPL.BP                        */
/* Also edit VOC and NEWVOC record $RELEASE          */
#define MAJOR_REV      1
#define MINOR_REV      0
#define BUILD          2
#define SD_REV_STAMP   "WS2.0-2"

#define SD_COPYRIGHT_YEAR "2007"

/* END-CODE */
